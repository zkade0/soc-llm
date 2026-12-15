#!/usr/bin/env python3
"""RQ1 in the proposal's own metrics: precision, recall, F1 and false-positive rate at a 0.5 threshold for the local
4B (raw production score) and the cloud (DeepSeek-Flash) on inv5's 199 corrected hand labels.

Two views, as in R5: the score-stratified *sample* as drawn, and the *whole day* (each label weighted by its score
band's real size, exactly as r5.load_hand / label.py do). Stdlib only; reads datasets/invitationals5/.

  python3 paper/rq1_prf.py
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, d) for d in ("pipeline", "models", "experiments", "analysis")]
from r5 import load_hand  # noqa: E402


def prf(hand, idx, weighted, thr=0.5):
    tp = fp = fn = tn = 0.0
    for x in hand:
        s = x[idx] if x[idx] is not None else 0.5   # a missing cloud verdict counts as undecided, as in r5.py
        w = x[6] if weighted else 1.0
        pred, y = s >= thr, x[3] == 1
        if pred and y:
            tp += w
        elif pred:
            fp += w
        elif y:
            fn += w
        else:
            tn += w
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * p * r / (p + r) if p + r else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    return p, r, f1, fpr


def main():
    hand = load_hand(os.path.join(ROOT, "datasets"))
    print(f"inv5 hand labels: n={len(hand)}, malicious={sum(x[3] for x in hand)}; threshold 0.5")
    print(f"{'scorer':8} {'view':10} {'P':>5} {'R':>5} {'F1':>5} {'FPR':>6}")
    for name, idx in (("4B", 4), ("cloud", 5)):
        for view, w in (("sample", False), ("whole-day", True)):
            p, r, f1, fpr = prf(hand, idx, w)
            print(f"{name:8} {view:10} {p:5.2f} {r:5.2f} {f1:5.2f} {fpr:6.3f}")


if __name__ == "__main__":
    main()
