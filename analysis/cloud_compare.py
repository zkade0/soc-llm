#!/usr/bin/env python3
"""Cloud-vs-local classifier comparison on the hand-labelled eval set (2026-11-02).

Question: does a frontier cloud model beat the deployed local Qwen3.5-4B at triaging WRCCDC events?

Method (fully offline, no API key, no cluster):
  - gold          datasets/invitationals5/labels.csv, the 199 usable hand labels (89 malicious / 110 benign).
  - local score   each labelled signature's p_malicious from datasets/invitationals5/signatures.csv (the 4B
                  production score from the Inv5 run the labels were drawn from). Joins 199/199.
  - cloud score   cloud_preds.jsonl: Claude Opus classifying the SAME event texts, done blind to the gold
                  label (fed only type/signature/example), under the production question
                  ("...scanning, brute force, exploitation, C2, lateral movement, exfiltration?").
                  This is the frontier-model option scored in-session, representative of an API call; it is
                  NOT a scripted logprob call, so read it as the relative-accuracy picture, not a byte-exact run.

AUC here is the same statistic the bakeoff uses (eval_run.py): P(score of a random malicious row > a random
benign row), ties 0.5. Run:  ./cloud_compare.py
"""
import csv, json, os, sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DS = os.path.join(HERE, "datasets", "invitationals5")


def auc(pos, neg):
    allv = sorted([(v, 1) for v in pos] + [(v, 0) for v in neg]); rs, i = 0.0, 0
    while i < len(allv):
        j = i
        while j < len(allv) and allv[j][0] == allv[i][0]:
            j += 1
        rs += (i + j + 1) / 2 * sum(t for _, t in allv[i:j]); i = j
    return (rs - len(pos) * (len(pos) + 1) / 2) / (len(pos) * len(neg)) if pos and neg else float("nan")


def metrics(rows, key):
    pos = [r[key] for r in rows if r["label"] == 1]; neg = [r[key] for r in rows if r["label"] == 0]
    tp = sum(r[key] >= .5 and r["label"] == 1 for r in rows); tn = sum(r[key] < .5 and r["label"] == 0 for r in rows)
    fp = sum(r[key] >= .5 and r["label"] == 0 for r in rows); fn = sum(r[key] < .5 and r["label"] == 1 for r in rows)
    prec = tp / (tp + fp) if tp + fp else float("nan"); rec = tp / (tp + fn) if tp + fn else float("nan")
    f1 = 2 * prec * rec / (prec + rec) if prec and rec else float("nan")
    return dict(AUC=auc(pos, neg), acc=(tp + tn) / len(rows), precision=prec, recall=rec, f1=f1,
                tp=tp, tn=tn, fp=fp, fn=fn)


def main():
    labs = [r for r in csv.DictReader(open(os.path.join(DS, "labels.csv"))) if r["label"] in ("0", "1")]
    sig2p = {r["signature"]: r["p_malicious"] for r in csv.DictReader(open(os.path.join(DS, "signatures.csv")))}
    cloud = {x["id"]: x["cloud_p"] for x in map(json.loads, open(os.path.join(DS, "cloud_preds.jsonl")))}
    rows = [{"id": i, "label": int(r["label"]), "type": r["type"],
             "local": float(sig2p.get(r["signature"]) or 0), "cloud": cloud[i]} for i, r in enumerate(labs)]
    ml, mc = metrics(rows, "local"), metrics(rows, "cloud")
    print(f"n={len(rows)}  malicious={sum(r['label'] for r in rows)}  benign={sum(1 - r['label'] for r in rows)}\n")
    print(f"{'metric':12}{'LOCAL 4B':>12}{'CLOUD Opus':>12}")
    for k in ("AUC", "acc", "precision", "recall", "f1"):
        print(f"{k:12}{ml[k]:>12.3f}{mc[k]:>12.3f}")
    print(f"{'tp/tn/fp/fn':12}{ml['tp']}/{ml['tn']}/{ml['fp']}/{ml['fn']:>5}"
          f"{mc['tp']}/{mc['tn']}/{mc['fp']}/{mc['fn']:>7}")
    ag = sum((r["local"] >= .5) == (r["cloud"] >= .5) for r in rows)
    print(f"\nagree (same side of 0.5): {ag}/{len(rows)} ({ag / len(rows):.0%})")
    import collections
    fn = collections.Counter(r["type"] for r in rows if r["cloud"] < .5 and r["label"] == 1)
    fpl = collections.Counter(r["type"] for r in rows if r["local"] >= .5 and r["label"] == 0)
    print(f"cloud false negatives by type: {dict(fn)}")
    print(f"local false positives by type: {dict(fpl)}")


if __name__ == "__main__":
    sys.exit(main())
