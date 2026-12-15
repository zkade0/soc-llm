#!/usr/bin/env python3
"""A3 (docs/A3-PREREG.md): security-tuned model bake-off on the inv5 hand labels.

  ./a3.py --score URL --name NAME [--base datasets]   # ask a qclassd server (whatever model it serves) about the 199
                                                      # labelled signatures, menus D and AB -> datasets/invitationals5/a3_NAME.jsonl
  ./a3.py --eval [--base datasets]                    # AUCs, DeLong, the pre-registered decision

Same question, system line and event text as production (day_classify.py: signatures.csv `example`); D = "1/0"
(production), AB = options malicious/benign in both orders, averaged (bakeoff.py --debias). No cloud calls."""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import argparse, json, os, sys, time, urllib.request
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
from r5 import ci, load_hand, wci
from stats_ci import delong

QUESTION = ("Is this network event likely malicious or attacker activity (for example scanning, brute force, "
            "exploitation, command-and-control, lateral movement, or data exfiltration)?")  # = day_classify.py
MODELS = ("qwen3.5-4b", "foundation-sec-8b")  # reference first
MENUS = ("D", "AB")


def ask(url, texts, options, menu="D", timeout=900):
    body = json.dumps({"question": QUESTION, "options": options, "menu": menu, "texts": texts}).encode()
    req = urllib.request.Request(url + "/classify", body, {"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(req, timeout=timeout))


def score(base, url, name):
    hand = load_hand(base)
    out = os.path.join(base, "invitationals5", f"a3_{name}.jsonl")
    res, served = {}, None
    t0 = time.time()
    for i in range(0, len(hand), 20):
        b = hand[i:i + 20]; texts = [h[2] for h in b]
        d = ask(url, texts, None, "D"); served = d.get("model")
        x = ask(url, texts, ["malicious", "benign"])["results"]; y = ask(url, texts, ["benign", "malicious"])["results"]
        pm = lambda r, k: r["probs"][k] if r["probs"] else 0.5  # no answer token where expected (coverage < 5 %)
        for h, rd, rx, ry in zip(b, d["results"], x, y):
            res[h[0]] = {"D": pm(rd, "yes"), "AB": (pm(rx, "malicious") + pm(ry, "malicious")) / 2,
                         "cov_D": rd["coverage"], "cov_AB": (rx["coverage"] + ry["coverage"]) / 2}
        print(f"  {len(res)}/{len(hand)}", flush=True)
    el = time.time() - t0
    with open(out, "w") as f:
        f.write(json.dumps({"_meta": {"name": name, "model": served, "n": len(res), "seconds": round(el, 1),
                                      "s_per_sig_3asks": round(el / len(res), 3)}}) + "\n")
        for k, v in res.items():
            f.write(json.dumps({"sig": k, **v}) + "\n")
    print(f"{name} ({served}): {len(res)} signatures in {el:.0f} s -> {out}")


def evaluate(base):
    hand = load_hand(base)
    sigs = [h[0] for h in hand]; y = [h[3] for h in hand]; w = [h[6] for h in hand]
    prod = [h[4] for h in hand]; cloud = [h[5] if h[5] is not None else 0.5 for h in hand]
    runs, meta = {}, {}
    for m in MODELS:
        p = os.path.join(base, "invitationals5", f"a3_{m}.jsonl")
        if not os.path.exists(p):
            print(f"missing {p}"); return 1
        rows = [json.loads(l) for l in open(p)]
        meta[m] = rows[0]["_meta"]; d = {r["sig"]: r for r in rows[1:]}
        for mn in MENUS:
            runs[(m, mn)] = [d[s][mn] for s in sigs]
            meta[(m, mn)] = sum(d[s]["cov_" + mn] for s in sigs) / len(sigs)
    print(f"== A3 on the inv5 hand labels: {len(y)} signatures, {sum(y)} malicious ==\n")
    print(f"  {'scorer':<26}{'coverage':>9}  {'sample AUC':<22}{'whole-day AUC':<22}{'s/sig (3 asks)':>14}")
    for (m, mn), s in runs.items():
        valid = "" if meta[(m, mn)] >= 0.8 else "  INVALID (coverage < 0.8)"
        print(f"  {m + ' ' + mn:<26}{meta[(m, mn)]:>9.2f}  {ci(y, s):<22}{wci(y, s, w):<22}{meta[m]['s_per_sig_3asks']:>14}{valid}")
    print(f"  {'production 4B (stored)':<26}{'':>9}  {ci(y, prod):<22}{wci(y, prod, w):<22}")
    print(f"  {'cloud (DeepSeek-Flash)':<26}{'':>9}  {ci(y, cloud):<22}{wci(y, cloud, w):<22}")
    best = {}
    for m in MODELS:
        ok = [mn for mn in MENUS if meta[(m, mn)] >= 0.8]
        best[m] = max(ok, key=lambda mn: delong(y, runs[(m, mn)], runs[(m, mn)])[0]) if ok else None
    print("\n  best valid menu per model (same optimistic selection for both): "
          + ", ".join(f"{m} {best[m]}" for m in MODELS))
    q, f = MODELS
    if not (best[q] and best[f]):
        print("  a model has no valid menu: decision not made"); return 0
    aq, af, z, p = delong(y, runs[(q, best[q])], runs[(f, best[f])])
    print(f"\n  PRIMARY  {f} {best[f]} − {q} {best[q]}: AUC {af:.3f} − {aq:.3f} = {af - aq:+.3f}, DeLong p = {p:.3f}")
    speed_ok = meta[f]["s_per_sig_3asks"] <= 3 * meta[q]["s_per_sig_3asks"]
    win = af > aq and p < 0.05
    print(f"  decision: {'ADOPT ' + f if win and speed_ok else 'keep ' + q}"
          + (" (wins but slower than 1/3 of the reference's speed: reported, not adopted)" if win and not speed_ok else ""))
    print("\n  secondary (paired DeLong):")
    for (a, am), (b, bm) in (((f, best[f]), ("cloud", None)), ((q, best[q]), ("cloud", None)),
                             ((q, "D"), ("prod", None)), ((f, "D"), (f, "AB")), ((q, "D"), (q, "AB"))):
        sa = runs[(a, am)]; sb = cloud if b == "cloud" else prod if b == "prod" else runs[(b, bm)]
        x1, x2, _, pp = delong(y, sa, sb)
        print(f"    {a + ' ' + am:<24} vs {(b + ' ' + bm) if bm else b:<24} {x1:.3f} vs {x2:.3f}  p = {pp:.3f}")
    r = [a - b for a, b in zip(runs[(q, "D")], prod)]
    print(f"\n  sanity: {q} D re-scored vs stored production p: mean |diff| {sum(map(abs, r)) / len(r):.3f}, "
          f"max {max(map(abs, r)):.3f}")
    return 0


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--base", default=os.path.join(HERE, "datasets"))
    ap.add_argument("--score"); ap.add_argument("--name"); ap.add_argument("--eval", action="store_true")
    a = ap.parse_args()
    if a.score:
        return score(a.base, a.score.rstrip("/"), a.name)
    return evaluate(a.base)


if __name__ == "__main__":
    sys.exit(main())
