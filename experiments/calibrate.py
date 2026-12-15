#!/usr/bin/env python3
"""Calibration of the deployed classifier's scores on the hand-labelled eval set (2026-11-02).

The pipeline's p_malicious is a raw next-token probability ratio: good for *ranking*, but not a calibrated
probability, so a 0.5 (or any) threshold is arbitrary. This measures how far off it is and whether a cheap
monotonic recalibration helps, so the operating threshold can be chosen on evidence.

  reliability   10 equal-width bins: mean predicted p vs. observed fraction malicious
  Brier         mean (p - y)^2  (lower = better)
  ECE           expected calibration error = sum_bins (n_bin/N) * |conf_bin - acc_bin|
  recalibration Platt (1-D logistic on the logit of p) and isotonic (pool-adjacent-violators),
                each scored out-of-fold with 5-fold CV so the numbers aren't in-sample-optimistic

  ./calibrate.py                 # as-is labels
  ./calibrate.py --corrected P   # read flipped labels from JSON {row_id: 0/1} (see docs/LABELING.md)
  ./calibrate.py --a1 [--save calibration/qwen3.5-4b-inv5.json]
                 # V8-PLAN.md A1: band-weighted fits (the labels were sampled equal-per-4B-score-band, so unweighted
                 # fits learn the sample's base rate, not the day's), out-of-fold metrics, and the uncertain-band
                 # (0.3 <= p < 0.7) share over EVERY signature of all six events, raw vs calibrated
"""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import csv, json, math, os, sys, argparse, random

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); DS = os.path.join(HERE, "datasets", "invitationals5")


def brier(ps, ys): return sum((p - y) ** 2 for p, y in zip(ps, ys)) / len(ys)


def ece(ps, ys, bins=10):
    N = len(ys); e = 0.0
    for b in range(bins):
        lo, hi = b / bins, (b + 1) / bins
        idx = [i for i, p in enumerate(ps) if (lo <= p < hi or (b == bins - 1 and p == 1.0))]
        if not idx: continue
        conf = sum(ps[i] for i in idx) / len(idx); acc = sum(ys[i] for i in idx) / len(idx)
        e += len(idx) / N * abs(conf - acc)
    return e


def reliability(ps, ys, bins=10):
    out = []
    for b in range(bins):
        lo, hi = b / bins, (b + 1) / bins
        idx = [i for i, p in enumerate(ps) if (lo <= p < hi or (b == bins - 1 and p == 1.0))]
        if idx:
            out.append((lo, hi, len(idx), sum(ps[i] for i in idx) / len(idx), sum(ys[i] for i in idx) / len(idx)))
    return out


def logit(p): p = min(max(p, 1e-6), 1 - 1e-6); return math.log(p / (1 - p))
def sig(z): return 1 / (1 + math.exp(-z))


def platt_fit(ps, ys, iters=500, lr=0.3, ws=None):
    ws = ws or [1.0] * len(ys)
    a, b = 1.0, 0.0; xs = [logit(p) for p in ps]; n = sum(ws)
    for _ in range(iters):
        ga = gb = 0.0
        for x, y, w in zip(xs, ys, ws):
            d = (sig(a * x + b) - y) * w; ga += d * x; gb += d
        a -= lr * ga / n; b -= lr * gb / n
    f = lambda p: sig(a * logit(p) + b)
    f.params = {"method": "platt", "a": a, "b": b}
    return f


def isotonic_fit(ps, ys, ws=None):  # pool-adjacent-violators on points sorted by p (weighted: [w*y, w, n] blocks)
    ws = ws or [1.0] * len(ys)
    pts = sorted(zip(ps, ys, ws)); xs = [p for p, _, _ in pts]
    lvl = [[y * w, w, 1] for _, y, w in pts]  # [weighted sum, weight, point count] per block, value = sum/weight
    i = 0
    while i < len(lvl) - 1:
        if lvl[i][0] / lvl[i][1] > lvl[i + 1][0] / lvl[i + 1][1]:
            lvl[i] = [lvl[i][0] + lvl[i + 1][0], lvl[i][1] + lvl[i + 1][1], lvl[i][2] + lvl[i + 1][2]]; del lvl[i + 1]
            if i: i -= 1
        else: i += 1
    yv, bnd = [], []; k = 0
    for s, w, c in lvl:
        yv.append(s / w); bnd.append((xs[k], xs[k + c - 1])); k += c
    def f(p):
        for (lo, hi), v in zip(bnd, yv):
            if p <= hi: return v
        return yv[-1]
    f.params = {"method": "isotonic", "upper": [hi for _, hi in bnd], "value": yv}
    return f


def cv_score(ps, ys, fit, k=5, seed=0, ws=None):
    idx = list(range(len(ys))); random.Random(seed).shuffle(idx)
    cal = [0.0] * len(ys)
    for f in range(k):
        te = set(idx[f::k]); tr = [i for i in idx if i not in te]
        kw = {"ws": [ws[i] for i in tr]} if ws else {}
        g = fit([ps[i] for i in tr], [ys[i] for i in tr], **kw)
        for i in te: cal[i] = g(ps[i])
    return cal


def load_calibrator(path):
    """raw p -> calibrated p from a file written by --a1 --save (Platt), for day_classify.py --calibration."""
    c = json.load(open(path))
    if c.get("method") != "platt":
        raise ValueError(f"{path}: unsupported calibrator {c.get('method')}")
    return lambda p: sig(c["a"] * logit(p) + c["b"])


def wbrier(ps, ys, ws): return sum(w * (p - y) ** 2 for p, y, w in zip(ps, ys, ws)) / sum(ws)


def wece(ps, ys, ws, bins=10):
    e, W = 0.0, sum(ws)
    for lo, hi, n, conf, acc, wt in wreliability(ps, ys, ws, bins):
        e += wt / W * abs(conf - acc)
    return e


def wreliability(ps, ys, ws, bins=10):
    out = []
    for b in range(bins):
        lo, hi = b / bins, (b + 1) / bins
        idx = [i for i, p in enumerate(ps) if (lo <= p < hi or (b == bins - 1 and p == 1.0))]
        if idx:
            wt = sum(ws[i] for i in idx)
            out.append((lo, hi, len(idx), sum(ps[i] * ws[i] for i in idx) / wt, sum(ys[i] * ws[i] for i in idx) / wt, wt))
    return out


def a1(save=None):
    sys.path.insert(0, HERE)
    import r5
    from stats_ci import auc, delong
    hand = r5.load_hand(os.path.join(HERE, "datasets"))
    ps = [x[4] for x in hand]; ys = [x[3] for x in hand]; ws = [x[6] for x in hand]
    au = lambda s: auc([v for v, y in zip(s, ys) if y], [v for v, y in zip(s, ys) if not y])
    print(f"A1: Qwen3.5-4B on the 199 corrected inv5 labels ({sum(ys)} malicious); whole-day = band-weighted\n")
    print(f"{'out-of-fold (5-fold)':<26}{'Brier day':>10}{'ECE day':>9}{'ECE sample':>11}{'AUC':>7}   DeLong vs raw")
    cands = {"raw": ps}
    for name, fit, w in (("Platt", platt_fit, None), ("isotonic", isotonic_fit, None),
                         ("Platt, weighted", platt_fit, ws), ("isotonic, weighted", isotonic_fit, ws)):
        cands[name] = cv_score(ps, ys, fit, ws=w)
    for name, c in cands.items():
        dl = "" if name == "raw" else "p=%.3g" % delong(ys, c, ps)[3]
        print(f"{name:<26}{wbrier(c, ys, ws):>10.3f}{wece(c, ys, ws):>9.3f}{ece(c, ys):>11.3f}{au(c):>7.3f}   {dl}")
    shown = ("raw", "Platt, weighted", "isotonic, weighted")
    print("\nreliability, whole-day weighted (out-of-fold): n = labelled items in the bin, obs = weighted share malicious")
    print("  bin        " + "".join(f"{n:<24}" for n in shown))
    tabs = [{r[0]: r for r in wreliability(cands[n], ys, ws)} for n in shown]
    for b in range(10):
        lo = b / 10
        f = lambda r: f"{r[2]:>4} {r[3]:>6.2f} {r[4]:>5.2f}" if r else f"{'':>4} {'-':>6} {'-':>5}"
        print(f"  [{lo:.1f},{lo + .1:.1f})  " + "".join(f"{f(t.get(lo)):<24}" for t in tabs))
    fits = {"Platt, weighted": platt_fit(ps, ys, ws=ws), "isotonic, weighted": isotonic_fit(ps, ys, ws)}  # all 199
    print("\nuncertain band (0.3 <= p < 0.7) over every signature (and every event), raw -> Platt w. | isotonic w.:")
    unc = lambda p: 0.3 <= p < 0.7
    for e in r5.EVENTS:
        d = os.path.join(HERE, "datasets", e)
        rows = list(csv.DictReader(open(os.path.join(d, "signatures.csv"))))
        v = r5.verdicts(d)
        pv = [(v.get(r["signature"], float(r["p_malicious"]) if r.get("p_malicious") else None), int(r["events"] or 0)) for r in rows]
        pv = [(p, n) for p, n in pv if p is not None]
        sh = lambda f: (sum(unc(f(p)) for p, _ in pv) / len(pv), sum(n for p, n in pv if unc(f(p))) / sum(n for _, n in pv))
        (sr, er), (sp, ep), (si, ei) = sh(lambda p: p), sh(fits["Platt, weighted"]), sh(fits["isotonic, weighted"])
        print(f"  {e:<16}{len(pv):>7} sigs  signatures {sr:6.1%} -> {sp:6.1%} | {si:6.1%}    events {er:6.1%} -> {ep:6.1%} | {ei:6.1%}")
    pp = fits["Platt, weighted"].params
    print(f"\nPlatt, weighted (all 199): p_cal = sigmoid({pp['a']:.3f} * logit(p) + {pp['b']:.3f});  raw -> calibrated:")
    print("  " + "  ".join(f"{x:.2f}->{fits['Platt, weighted'](x):.2f}" for x in (0.1, 0.3, 0.5, 0.7, 0.9, 0.95, 0.98, 0.99)))
    iso = fits["isotonic, weighted"].params; blocks = []
    for hi, val in zip(iso["upper"], iso["value"]):  # merge neighbouring blocks with the same value (display only)
        if blocks and abs(blocks[-1][1] - val) < 1e-12:
            blocks[-1][0] = hi
        else:
            blocks.append([hi, val])
    print("isotonic, weighted (all 199), raw-score blocks: " + ", ".join(f"<= {hi:.3f} -> {v:.2f}" for hi, v in blocks))
    g = fits["Platt, weighted"]  # deployed: monotone (keeps the ranking), no significant AUC loss
    if save:
        os.makedirs(os.path.dirname(save) or ".", exist_ok=True)
        json.dump({"model": "mlx-community/Qwen3.5-4B-4bit", "fit_on": "inv5 199 corrected labels, band-weighted",
                   "use": "p_cal = 1 / (1 + exp(-(a * logit(p) + b))), logit clipped at p in [1e-6, 1 - 1e-6]", **g.params},
                  open(save, "w"), indent=1)
        print(f"wrote {save}")


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--corrected"); ap.add_argument("--a1", action="store_true")
    ap.add_argument("--save"); a = ap.parse_args()
    if a.a1:
        return a1(a.save)
    labs = [r for r in csv.DictReader(open(os.path.join(DS, "labels.csv"))) if r["label"] in ("0", "1")]
    sig2p = {r["signature"]: r["p_malicious"] for r in csv.DictReader(open(os.path.join(DS, "signatures.csv")))}
    ps = [float(sig2p.get(r["signature"]) or 0) for r in labs]
    if a.corrected:
        c = json.load(open(a.corrected)); ys = [int(c[str(i)]) for i in range(len(labs))]; tag = "CORRECTED"
    else:
        ys = [int(r["label"]) for r in labs]; tag = "AS-IS"
    print(f"Local Qwen-4B scores, {tag} labels  (n={len(ys)}, malicious={sum(ys)})\n")
    print(f"{'':16}{'Brier':>9}{'ECE':>9}")
    print(f"{'raw':16}{brier(ps,ys):9.3f}{ece(ps,ys):9.3f}")
    pl = cv_score(ps, ys, platt_fit); print(f"{'Platt (5-fold)':16}{brier(pl,ys):9.3f}{ece(pl,ys):9.3f}")
    iso = cv_score(ps, ys, isotonic_fit); print(f"{'isotonic (5-fold)':16}{brier(iso,ys):9.3f}{ece(iso,ys):9.3f}")
    print("\nreliability (raw):  bin   n   mean_p  obs_malicious")
    for lo, hi, n, conf, acc in reliability(ps, ys):
        print(f"  [{lo:.1f},{hi:.1f})  {n:4d}   {conf:.2f}    {acc:.2f}")
    # suggest a threshold on the isotonic curve: smallest raw p whose calibrated prob >= 0.5
    g = isotonic_fit(ps, ys); grid = sorted(set(round(x, 3) for x in ps))
    thr = next((x for x in grid if g(x) >= 0.5), None)
    print(f"\nraw-score threshold where calibrated P(malicious) crosses 0.5: {thr}")


if __name__ == "__main__":
    sys.exit(main())
