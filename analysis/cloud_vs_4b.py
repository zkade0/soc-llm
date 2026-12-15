#!/usr/bin/env python3
"""Per-event local-4B vs cloud agreement. Joins the local 4B verdicts (day_classify.py; key 'sig') with the cloud
DeepSeek-Flash silver labels (cloud_adjudicate.py flash_preds.jsonl; key 'signature') on the signature string.
Cloud = silver standard (no hand labels on these events). Reports overlap, Pearson r, threshold-0.5 agreement and the
4B's AUC against the cloud's binary call. Stdlib only.

  ./cloud_vs_4b.py [--base datasets] [--out datasets/cloud_vs_4b.json] [event ...]
4B verdicts are read from <event>/verdicts_4b.jsonl, else <event>/verdicts/*/verdicts.jsonl."""
import argparse, glob, json, math, os, statistics

DEFAULT = ["quals", "invitationals2", "invitationals3", "invitationals4", "invitationals6"]


def load(path, key):
    d = {}
    for l in open(path):
        l = l.strip()
        if l:
            r = json.loads(l)
            if r.get("p") is not None:
                d[r[key]] = r["p"]
    return d


def auc(scores, labels):  # rank-sum AUC with average ranks for ties
    n1 = sum(labels); n2 = len(labels) - n1
    if not n1 or not n2:
        return float("nan")
    order = sorted(range(len(scores)), key=lambda i: scores[i]); ranks = [0.0] * len(scores); i = 0
    while i < len(order):
        j = i
        while j < len(order) and scores[order[j]] == scores[order[i]]:
            j += 1
        for k in range(i, j):
            ranks[order[k]] = (i + 1 + j) / 2.0
        i = j
    return (sum(r for r, y in zip(ranks, labels) if y) - n1 * (n1 + 1) / 2) / (n1 * n2)


def pearson(xs, ys):
    mx, my = statistics.mean(xs), statistics.mean(ys)
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    den = math.sqrt(sum((x - mx) ** 2 for x in xs)) * math.sqrt(sum((y - my) ** 2 for y in ys))
    return num / den if den else float("nan")


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("events", nargs="*")
    ap.add_argument("--base", default=os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "datasets"))
    ap.add_argument("--out")
    a = ap.parse_args(); rows = []
    print(f"{'event':<16}{'overlap':>8}{'4B p':>7}{'cloud p':>8}{'Pearson':>9}{'agree@.5':>10}{'AUC vs cloud':>14}{'cloud mal%':>11}")
    for ev in a.events or DEFAULT:
        d = os.path.join(a.base, ev)
        vp = os.path.join(d, "verdicts_4b.jsonl")
        if not os.path.exists(vp):
            vp = (sorted(glob.glob(os.path.join(d, "verdicts", "*", "verdicts.jsonl"))) or [None])[0]
        fp = os.path.join(d, "flash_preds.jsonl")
        if not vp or not os.path.exists(fp):
            print(f"{ev:<16}  (missing 4B verdicts or cloud preds)"); continue
        v4, cl = load(vp, "sig"), load(fp, "signature"); common = sorted(set(v4) & set(cl))
        if not common:
            print(f"{ev:<16}  (no overlap)"); continue
        xs = [v4[s] for s in common]; ys = [cl[s] for s in common]; lab = [y >= 0.5 for y in ys]
        agree = sum((x >= 0.5) == y for x, y in zip(xs, lab)) / len(common)
        r = {"event": ev, "overlap": len(common), "mean_4b": round(statistics.mean(xs), 3),
             "mean_cloud": round(statistics.mean(ys), 3), "pearson": round(pearson(xs, ys), 3),
             "agree_0.5": round(agree, 3), "auc_4b_vs_cloud": round(auc(xs, lab), 3),
             "cloud_mal_frac": round(sum(lab) / len(lab), 3)}
        rows.append(r)
        print(f"{ev:<16}{r['overlap']:>8}{r['mean_4b']:>7.2f}{r['mean_cloud']:>8.2f}{r['pearson']:>9.2f}"
              f"{agree:>10.1%}{r['auc_4b_vs_cloud']:>14.3f}{r['cloud_mal_frac']:>11.1%}")
    out = a.out or os.path.join(a.base, "cloud_vs_4b.json")
    json.dump(rows, open(out, "w"), indent=1); print("wrote", out)


if __name__ == "__main__":
    main()
