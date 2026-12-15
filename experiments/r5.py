#!/usr/bin/env python3
"""Baselines and error bars for the per-signature triage (V8-PLAN.md R5). Stdlib only.

Every number gets a 95% bootstrap CI; model-vs-model AUC claims get a paired DeLong test (same items).
  A  silver, leave-one-event-out: ~500 cloud-labelled signatures per event (flash_preds.jsonl; cloud p >= 0.5 =
     malicious). Learned baselines are trained on the OTHER five events' cloud labels and tested on the held-out
     one; the 4B (prompted cold, never trained) is scored on the same items. "AUC vs cloud" is agreement, not truth.
  B  hand labels: the 199 corrected inv5 labels (labels.csv + labels_corrected.json, as calibrate.py reads them).
     Learned baselines are trained on the five other events only, so nothing from inv5 leaks in.
Baselines (all see only what the 4B sees: the signature's example event text):
  rule        hand-set: attack-tool user agent (netmap.py's TOOLS list), a Zeek NOTICE / Suricata ALERT, or a CONN
              port-scan / host-sweep signature -> 1, else 0
  type prior  share of cloud-malicious signatures per event type (HTTP, DNS, CONN, ...) in the training events
  logreg      logistic regression on the example's words, key=value pairs (digits normalised) and type; L2, class-
              weighted (V8-PLAN.md says random forest; logreg keeps the repo stdlib-only -- logged as a deviation)

  ./r5.py [--base datasets] [--out docs/R5-RESULTS.txt]"""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import argparse, csv, json, math, os, random, re, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from stats_ci import auc, boot_auc_ci, delong

csv.field_size_limit(10 ** 8)
BANDS = [0, 0.3, 0.5, 0.7, 0.9, 1.01]  # = label.py
EVENTS = ["quals", "invitationals2", "invitationals3", "invitationals4", "invitationals5", "invitationals6"]
# = netmap.py TOOLS (netmap.py runs at import, so it can't be imported)
TOOLS = re.compile(r"user_agent=(gobuster|sqlmap|WPScan|Nikto|hydra|Mozilla/5\.0 \(compatible; Nmap|masscan|ffuf|"
                   r"feroxbuster|dirbuster|nuclei)", re.I)


def verdicts(d):
    p = os.path.join(d, "verdicts_4b.jsonl")
    if not os.path.exists(p):
        p = os.path.join(d, "verdicts", "qwen3.5-4b-4bit", "verdicts.jsonl")
    v = {}
    if os.path.exists(p):
        for l in open(p):
            r = json.loads(l)
            if r.get("p") is not None:
                v[r["sig"]] = max(r["p"], v.get(r["sig"], -1))  # day_classify.py keeps the max across Macs
    return v


def load_event(base, e):
    """Cloud-labelled signatures of one event: [(sig, type, text, cloud_p, p4b)]."""
    d = os.path.join(base, e)
    sigtab = {r["signature"]: r for r in csv.DictReader(open(os.path.join(d, "signatures.csv")))}
    v = verdicts(d)
    out, miss = [], 0
    for l in open(os.path.join(d, "flash_preds.jsonl")):
        r = json.loads(l)
        if r.get("p") is None:
            continue
        s = r["signature"]; row = sigtab.get(s)
        p4 = v.get(s)
        if p4 is None and row and row.get("p_malicious"):
            p4 = float(row["p_malicious"])  # inv5: verdicts live in signatures.csv / events
        if row is None or p4 is None:
            miss += 1; continue
        out.append((s, row["type"], row["example"], r["p"], p4))
    return out, miss


def load_hand(base):
    d = os.path.join(base, "invitationals5")
    labs = [r for r in csv.DictReader(open(os.path.join(d, "labels.csv"))) if r["label"] in ("0", "1")]
    c = json.load(open(os.path.join(d, "labels_corrected.json")))
    sigs = list(csv.DictReader(open(os.path.join(d, "signatures.csv"))))
    sig2p = {r["signature"]: r["p_malicious"] for r in sigs}
    cloud = {json.loads(l)["signature"]: json.loads(l)["p"] for l in open(os.path.join(d, "flash_preds.jsonl"))}
    # label.py sampled equal counts per (HTTP or not) x p_context band; weight = band size / labelled rows in band,
    # so weighted numbers describe the whole day rather than the score-stratified sample (as label.py score does)
    band = lambda r: (r["type"] == "HTTP", next(i for i in range(len(BANDS) - 1) if float(r["p_context"] or 0) < BANDS[i + 1]))
    size = {}
    for r in sigs:
        size[band(r)] = size.get(band(r), 0) + 1
    ctx = {r["signature"]: r for r in sigs}
    got = {}
    for r in labs:
        got[band(ctx[r["signature"]])] = got.get(band(ctx[r["signature"]]), 0) + 1
    return [(r["signature"], r["type"], r["example"], int(c[str(i)]), float(sig2p.get(r["signature"]) or 0),
             cloud.get(r["signature"]), size[band(ctx[r["signature"]])] / got[band(ctx[r["signature"]])])
            for i, r in enumerate(labs)]


def feats(typ, text):
    t = text.lower()
    f = {"T:" + typ}
    f.update("kv:" + re.sub(r"\d+", "0", k)[:40] for k in re.findall(r"[a-z_]+=[^\s,;]+", t))
    f.update("w:" + w for w in re.findall(r"[a-z][a-z_\-]{2,}", t))
    return f


def rule(sig, typ, text):
    return float(bool(TOOLS.search(text)) or typ in ("NOTICE", "ALERT") or sig.startswith('["CONN", "port-scan"')
                 or sig.startswith('["CONN", "host-sweep"'))


class TypePrior:
    def __init__(self, items):  # items: [(typ, y)]
        n, k = {}, {}
        for t, y in items:
            n[t] = n.get(t, 0) + 1; k[t] = k.get(t, 0) + y
        base = sum(k.values()) / max(1, sum(n.values()))
        self.p = {t: (k[t] + base) / (n[t] + 1) for t in n}; self.base = base

    def __call__(self, typ):
        return self.p.get(typ, self.base)


class LogReg:
    def __init__(self, X, y, l2=1e-3, epochs=30, lr=0.2, seed=0):
        self.w, self.b = {}, 0.0
        pos = sum(y); neg = len(y) - pos
        cw = {1: len(y) / (2 * max(1, pos)), 0: len(y) / (2 * max(1, neg))}
        idx = list(range(len(X))); r = random.Random(seed)
        for ep in range(epochs):
            r.shuffle(idx); a = lr / (1 + ep)
            for i in idx:
                g = (self.prob(X[i]) - y[i]) * cw[y[i]]
                for f in X[i]:
                    self.w[f] = self.w.get(f, 0.0) * (1 - a * l2) - a * g
                self.b -= a * g

    def prob(self, x):
        z = self.b + sum(self.w.get(f, 0.0) for f in x)
        return 1 / (1 + math.exp(-max(-30, min(30, z))))


def wauc(y, s, w):
    """AUC with per-item weights (a pair counts w_i * w_j)."""
    num = den = 0.0
    for i in range(len(y)):
        if not y[i]:
            continue
        for j in range(len(y)):
            if y[j]:
                continue
            ww = w[i] * w[j]; den += ww
            num += ww * (1.0 if s[i] > s[j] else 0.5 if s[i] == s[j] else 0.0)
    return num / den if den else float("nan")


def wci(y, s, w, n=500, seed=0):
    r = random.Random(seed)
    bs = []
    for _ in range(n):
        ix = [r.randrange(len(y)) for _ in y]
        bs.append(wauc([y[i] for i in ix], [s[i] for i in ix], [w[i] for i in ix]))
    bs = sorted(b for b in bs if b == b)
    return f"{wauc(y, s, w):.3f} [{bs[int(0.025 * len(bs))]:.3f}-{bs[int(0.975 * len(bs)) - 1]:.3f}]"


def ci(y, s):
    pos = [v for v, t in zip(s, y) if t]; neg = [v for v, t in zip(s, y) if not t]
    if not pos or not neg:
        return "n/a (one class)"
    a, lo, hi = boot_auc_ci(pos, neg)
    return f"{a:.3f} [{lo:.3f}-{hi:.3f}]"


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--base", default="datasets"); ap.add_argument("--out")
    a = ap.parse_args()
    lines = []
    say = lambda s="": (print(s), lines.append(s))
    data = {}
    for e in EVENTS:
        data[e], miss = load_event(a.base, e)
        say(f"{e:<16} {len(data[e])} cloud-labelled signatures with a 4B verdict ({miss} without), "
            f"cloud-malicious {sum(x[3] >= 0.5 for x in data[e]) / max(1, len(data[e])):.0%}")

    def train(exclude):
        tr = [x for e in EVENTS if e not in exclude for x in data[e]]
        X = [feats(t, tx) for _, t, tx, _, _ in tr]; y = [int(c >= 0.5) for _, _, _, c, _ in tr]
        return LogReg(X, y), TypePrior([(t, yy) for (_, t, _, _, _), yy in zip(tr, y)]), len(tr)

    say("\n== A. silver labels, leave-one-event-out: AUC vs the cloud's call [95% bootstrap CI] ==")
    say(f"  {'held out':<16}{'n':>5}{'mal':>6}  {'4B (cold)':<22}{'logreg':<22}{'type prior':<22}{'rule':<22}DeLong 4B vs logreg")
    allA = {k: [] for k in ("y", "4b", "lr", "tp", "rule")}
    for e in EVENTS:
        lr_, tp, ntr = train({e})
        te = data[e]
        y = [int(c >= 0.5) for _, _, _, c, _ in te]
        s4 = [p for *_, p in te]
        slr = [lr_.prob(feats(t, tx)) for _, t, tx, _, _ in te]
        stp = [tp(t) for _, t, _, _, _ in te]
        sru = [rule(s, t, tx) for s, t, tx, _, _ in te]
        for k, v in (("y", y), ("4b", s4), ("lr", slr), ("tp", stp), ("rule", sru)):
            allA[k] += v
        a4, alr, z, p = delong(y, s4, slr)
        dl = "n/a" if p != p else f"z={z:+.2f} p={p:.3g}"
        say(f"  {e:<16}{len(te):>5}{sum(y) / len(y):>6.0%}  {ci(y, s4):<22}{ci(y, slr):<22}{ci(y, stp):<22}{ci(y, sru):<22}{dl}")
    a4, alr, z, p = delong(allA["y"], allA["4b"], allA["lr"])
    say(f"  {'pooled':<16}{len(allA['y']):>5}{sum(allA['y']) / len(allA['y']):>6.0%}  {ci(allA['y'], allA['4b']):<22}"
        f"{ci(allA['y'], allA['lr']):<22}{ci(allA['y'], allA['tp']):<22}{ci(allA['y'], allA['rule']):<22}z={z:+.2f} p={p:.3g}")

    say("\n== B. inv5 hand labels (199, corrected): AUC vs truth [95% bootstrap CI]; DeLong vs the 4B ==")
    hand = load_hand(a.base)
    lr_, tp, ntr = train({"invitationals5"})
    y = [x[3] for x in hand]
    scores = {"4B (cold)": [x[4] for x in hand],
              "cloud (DeepSeek-Flash)": [x[5] if x[5] is not None else 0.5 for x in hand],
              f"logreg ({ntr} cloud labels, 5 other events)": [lr_.prob(feats(t, tx)) for _, t, tx, *_ in hand],
              "type prior (5 other events)": [tp(t) for _, t, *_ in hand],
              "rule": [rule(s, t, tx) for s, t, tx, *_ in hand]}
    w = [x[6] for x in hand]
    say(f"  n={len(y)}, malicious={sum(y)}; cloud verdict missing for {sum(x[5] is None for x in hand)} (scored 0.5)")
    say("  sample AUC = on the 199 as drawn (equal counts per 4B score band); whole-day AUC = bands re-weighted to their"
        "\n  real size (label.py's correction). DeLong is on the sample (paired, unweighted).")
    say(f"  {'':<46}{'sample AUC':<24}{'whole-day AUC':<24}DeLong vs 4B (sample)")
    for name, sc in scores.items():
        dl = ""
        if not name.startswith("4B"):
            a4, ab, z, p = delong(y, scores["4B (cold)"], sc)
            dl = f"4B - this = {a4 - ab:+.3f}, z={z:+.2f}, p={p:.3g}"
        say(f"  {name[:45]:<46}{ci(y, sc):<24}{wci(y, sc, w):<24}{dl}")
    # rank-only reading of the hand-label numbers: top-k precision is what a reviewer sees
    say("\n  precision in the top 25 / top 49 (49 = number of truly malicious):")
    for name, s in scores.items():
        order = sorted(range(len(y)), key=lambda i: -s[i])
        say(f"  {name[:45]:<46}{sum(y[i] for i in order[:25]) / 25:.0%} / {sum(y[i] for i in order[:49]) / 49:.0%}")
    if a.out:
        open(a.out, "w").write("\n".join(lines) + "\n")
        print(f"\nwrote {a.out}")


if __name__ == "__main__":
    sys.exit(main())
