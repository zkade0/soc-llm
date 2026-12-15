#!/usr/bin/env python3
"""Analyze the cloud adjudicator (flash_preds.jsonl) against the local 4B and the gold labels: ranking (AUC),
operating-point precision/recall, ensemble options (averaging, max, and a 4B-triage / Flash-adjudicate band),
error breakdown by type, decisiveness, scanner recall, and 4B-vs-Flash disagreement resolution. Label-free
except for the AUC/accuracy section, which needs labels.csv (+ optional corrected labels).

  ./cloud_analysis.py datasets/invitationals5 --corrected datasets/invitationals5/labels_corrected.json
"""
import csv, json, os, sys, re, argparse, collections

ATK = re.compile(r'user_agent=(gobuster|sqlmap|wpscan|nmap|nikto|hydra)', re.I)


def auc(pos, neg):
    allv = sorted([(v, 1) for v in pos] + [(v, 0) for v in neg]); rs = i = 0
    while i < len(allv):
        j = i
        while j < len(allv) and allv[j][0] == allv[i][0]:
            j += 1
        rk = (i + j - 1) / 2 + 1; rs += sum(rk for v, y in allv[i:j] if y == 1); i = j
    n1 = len(pos); n0 = len(neg)
    return (rs - n1 * (n1 + 1) / 2) / (n1 * n0) if n1 and n0 else float("nan")


ENSEMBLES = {  # name -> f(p4b, pfl)
    "local 4B": lambda a, b: a,
    "cloud Flash": lambda a, b: b,
    "avg(4B,Flash)": lambda a, b: (a + b) / 2,
    "max(4B,Flash)": lambda a, b: max(a, b),
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dataset"); ap.add_argument("--corrected")
    ap.add_argument("--preds", default="flash_preds.jsonl", help="cloud preds file in the dataset dir to analyze")
    ap.add_argument("--band", default="0.3,0.7", help="4B uncertain band Flash adjudicates in the hybrid tier")
    a = ap.parse_args(); D = a.dataset
    flash = {json.loads(l)["signature"]: json.loads(l)["p"] for l in open(os.path.join(D, a.preds))}
    b4 = {r["signature"]: float(r["p_malicious"] or 0) for r in csv.DictReader(open(os.path.join(D, "signatures.csv")))}
    labs = [r for r in csv.DictReader(open(os.path.join(D, "labels.csv"))) if r["label"] in ("0", "1")]
    corr = json.load(open(a.corrected)) if a.corrected else None
    rows = []  # (type, example, gold, p4b, pfl)
    for i, r in enumerate(labs):
        s = r["signature"]
        if s in flash and s in b4:
            gold = int(corr[str(i)]) if corr else int(r["label"])
            rows.append((json.loads(s)[0], r["example"], gold, b4[s], flash[s]))
    n = len(rows); mal = sum(r[2] for r in rows)
    tag = "CORRECTED" if corr else "as-is"
    print(f"=== {os.path.basename(D.rstrip('/'))} vs {tag} labels (n={n}, malicious={mal}) ===")
    print(f"  {'model':16}{'AUC':>7}{'prec':>7}{'rec':>7}{'FP':>5}{'FN':>5}")
    for name, f in ENSEMBLES.items():
        g = [f(r[3], r[4]) for r in rows]
        pos = [p for p, r in zip(g, rows) if r[2] == 1]; neg = [p for p, r in zip(g, rows) if r[2] == 0]
        tp = sum(p >= .5 for p, r in zip(g, rows) if r[2] == 1); fp = sum(p >= .5 for p, r in zip(g, rows) if r[2] == 0)
        fn = sum(p < .5 for p, r in zip(g, rows) if r[2] == 1)
        prec = tp / (tp + fp) if tp + fp else 0; rec = tp / (tp + fn) if tp + fn else 0
        print(f"  {name:16}{auc(pos,neg):>7.3f}{prec:>7.2f}{rec:>7.2f}{fp:>5}{fn:>5}")
    lo, hi = (float(x) for x in a.band.split(","))
    g = [(r[4] if lo <= r[3] <= hi else r[3]) for r in rows]
    pos = [p for p, r in zip(g, rows) if r[2] == 1]; neg = [p for p, r in zip(g, rows) if r[2] == 0]
    print(f"  hybrid 4B+Flash@[{lo},{hi}]: AUC={auc(pos,neg):.3f}  (Flash adjudicated {sum(lo<=r[3]<=hi for r in rows)}/{n})")

    print("\n  Flash false positives by type:", dict(collections.Counter(r[0] for r in rows if r[2] == 0 and r[4] >= .5).most_common()))
    for nm, k in (("4B", 3), ("Flash", 4)):
        print(f"  {nm} decisiveness (score <0.1 or >0.9): {sum(r[k]<.1 or r[k]>.9 for r in rows)/n:.0%}")
    red = [r for r in rows if ATK.search(r[1])]
    if red:
        print(f"  attack-tool-UA scanners: {len(red)} rows, Flash mean p={sum(r[4] for r in red)/len(red):.2f}, 4B mean p={sum(r[3] for r in red)/len(red):.2f}")
    ag = sum((r[3] >= .5) == (r[4] >= .5) for r in rows); dis = [r for r in rows if (r[3] >= .5) != (r[4] >= .5)]
    print(f"  4B/Flash agree {ag}/{n} ({100*ag/n:.0f}%); on {len(dis)} disagreements vs gold -> 4B right {sum((r[3]>=.5)==(r[2]==1) for r in dis)}, Flash right {sum((r[4]>=.5)==(r[2]==1) for r in dis)}")


if __name__ == "__main__":
    sys.exit(main())
