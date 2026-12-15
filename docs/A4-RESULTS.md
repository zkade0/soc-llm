# A4 — the two-tier cascade (2026-11-14)

Pre-registration: [A4-PREREG.md](A4-PREREG.md) (commit `c59e8c2`, before the evaluation ran). Raw output:
[A4-RESULTS.txt](A4-RESULTS.txt). Code: `cascade.py` (`--eval`, `--route`, `--merge`) + `cloud_adjudicate.py --sigs`.
No new cloud calls: the 199 inv5 hand labels already carry both the 4B score and the cloud verdict (R5 set B).

## Result: criterion not met

The cascade reaches "within noise of the cloud on everything" (AUC no more than 0.02 below, DeLong p ≥ 0.05) only at
a **30 % budget** (band policy; 31 % of signatures realised, ~22,000 calls on inv5). The pre-registered bar was
≤ 20 %. band+top needs 50 %.

| scorer (inv5) | share of signatures to the cloud | calls | metered $ | sample AUC | vs cloud | vs 4B |
|---|---|---|---|---|---|---|
| 4B alone | 0 % | 0 | 0 | 0.758 [0.672–0.836] | −0.110, p = 0.002 | — |
| **band 5 %** | 5.4 % | 3,816 | 0.80 | **0.824** [0.744–0.895] | −0.044, p = 0.12 | **+0.065, p = 0.004** |
| band 20 % | 21.1 % | 14,946 | 3.14 | 0.841 [0.761–0.912] | −0.027, p = 0.10 | +0.083, p = 0.006 |
| band 30 % | 31.2 % | 22,069 | 4.63 | 0.874 [0.801–0.936] | +0.006, p = 0.054 | +0.115, p = 0.001 |
| cloud on everything | 100 % | 70,691 | 14.85 | 0.868 [0.794–0.931] | — | +0.110, p = 0.002 |

Whole-day AUC (bands re-weighted) moves only 0.973 → 0.977 at 5 % and 0.985 for the full cloud — as in R5, most
of a real day is easy, so the gain is in the hard cases the sample over-represents.

## What this says

1. **A small budget buys most of the gain.** Sending the 5 % of signatures the calibrated 4B is least sure about
   recovers ~60 % of the 4B→cloud gap (+0.065 of +0.110) for ~5 % of the calls; top-25 precision 84 % → 96 %.
   That improvement over the 4B alone is significant; matching the cloud is not.
2. **Closing the last gap costs a lot.** Between 5 % and 20 % the AUC barely moves (0.824 → 0.841, with a dip at
   10 % that is sampling noise: 199 labels). The remaining errors are not near 0.5 — A1 found the 4B's raw 0.8–0.9
   scores are mostly benign, i.e. *confidently wrong*. Uncertainty routing cannot find those; it takes ~30 % to
   sweep them in by brute force.
3. **"Top-N" confirmation does not help here.** Spending half the budget on the highest scores is worse at every
   budget: the 4B's top is already right (84 % top-25 precision), and its high scores tie in large blocks, so the
   top half overshoots (5 % budget → 11.8 % realised).

## Caveats

- One event, 199 labels (49 malicious): the CIs are wide and the AUC curve is not monotone in budget.
- The calibrator was fitted on these same labels. It is monotone, so it only places "0.5" (raw ≈ 0.72); routing is
  otherwise label-free.
- The labels were sampled stratified by 4B score band, which over-represents the band the cascade routes; the
  whole-day column corrects for that and shows a much smaller effect.
- Metered cost uses $0.00021/call (docs/COST.md); on the opencode-go subscription it is $0.

## Use

```
./cascade.py --route datasets/<event> --budget 0.05          # -> cascade_route.txt (reports new calls / cost)
./cloud_adjudicate.py datasets/<event> --sigs datasets/<event>/cascade_route.txt   # run via !
./cascade.py --merge datasets/<event> --budget 0.05          # -> cascade_scores.csv (p_final per signature)
```

Recommended default: **5 %** — the knee of the curve. For "as good as the cloud", the evidence says ~30 %, or a
better first tier (A3) rather than more routing.
