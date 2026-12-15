# A1 — calibrating the 4B (2026-11-04)

V8-PLAN.md A1. `./calibrate.py --a1 --save calibration/qwen3.5-4b-inv5.json` → raw output
[A1-RESULTS.txt](A1-RESULTS.txt). Calibrator: [calibration/qwen3.5-4b-inv5.json](../calibration/qwen3.5-4b-inv5.json).

## What changed in the method

The 199 inv5 hand labels were sampled with **equal counts per 4B score band** (label.py). Fitting on them unweighted
— what calibrate.py did before — learns the *sample's* 25 % malicious rate, not a real day's. A1 fits with band
weights (each label stands for its band's real size, as `label.py score` and R5 do) and scores every candidate
**out-of-fold** (5-fold). The old unweighted mode is unchanged (verified byte-identical output).

## Results (out-of-fold, 199 labels, 49 malicious)

| calibrator | Brier (day) | ECE (day) | AUC | AUC loss vs raw (DeLong) |
|---|---|---|---|---|
| raw 4B score | 0.068 | 0.081 | 0.758 | — |
| Platt, unweighted (old) | 0.112 | 0.215 | 0.742 | p = 0.05 |
| isotonic, unweighted (old) | 0.042 | 0.018 | 0.732 | p = 0.10 |
| **Platt, weighted (chosen)** | **0.053** | **0.051** | **0.753** | **p = 0.26 (none)** |
| isotonic, weighted | 0.043 | 0.029 | 0.715 | p = 0.003 (real loss) |

Chosen: **weighted Platt**, `p_cal = sigmoid(1.320 · logit(p) − 1.225)`. It is monotone, so the deployed ranking — and
any AUC — is unchanged by construction; the out-of-fold 0.753 vs 0.758 is fold noise. Isotonic calibrates slightly
better but collapses raw 0.50–0.94 into one value (0.30), destroying ranking there, so it fails "no AUC loss".

Raw → calibrated: 0.10→0.02, 0.30→0.09, 0.50→0.23, 0.70→0.47, 0.90→0.84, 0.95→0.93, 0.98→0.98.

**Uncertain band (0.3 ≤ p < 0.7)**, over every scored signature of each event (target < 8 %):

| event | signatures raw → calibrated | events raw → calibrated |
|---|---|---|
| quals | 1.6 % → 0.7 % | 26.9 % → 26.0 % |
| inv2 | 15.2 % → 7.8 % | 47.1 % → 25.8 % |
| inv3 | 14.5 % → 4.4 % | 18.1 % → 27.1 % |
| inv4 | 33.0 % → **26.7 %** | 44.6 % → 25.0 % |
| inv5 | 14.9 % → 1.9 % | 69.7 % → 31.8 % |
| inv6 | 2.5 % → 1.1 % | 27.0 % → 15.7 % |

## Against the A1 criteria

- **No AUC loss — met** (monotone; ranking identical).
- **Uncertain band < 8 % — met on 5 of 6 events by signature count; not on inv4 (26.7 %).** Weighted by event volume
  the band roughly halves on most events but stays 16–32 %, because a few huge "normal" CONN signatures sit at
  raw 0.6–0.8.
- **Reliability near-diagonal — only at the ends.** Below 0.3 and above 0.9 the calibrated score is honest. In the
  middle it is not, and cannot be: the 4B's raw 0.8–0.9 scores are only ~4 % malicious (weighted), *fewer* than raw
  0.3–0.4. The raw score is out of order there, and a monotone calibrator can only relabel scores, not reorder
  them. That needs a better model or input (A2 behaviour-first, A3 bake-off), not calibration.

## Honest framing

- Shrinking the band is mostly *relabelling*: raw 0.5 now reads 0.23. It cuts reviewer cost only for a policy of
  "review everything in 0.3–0.7". A reviewer working top-down (rank) sees exactly the same order as before.
- The useful part is that the numbers now mean something on inv5: calibrated ≥ 0.9 is ~100 % malicious, < 0.3 is
  ~10 %, so a threshold can be chosen on evidence instead of at an arbitrary 0.5.
- Fitted on one day's 199 labels; applying it to the other five events assumes the 4B's score means the same thing
  on every day. There are no labels to check that (R4 plants are conn-only, where the 4B adds nothing).
- Wired in, opt-in: `day_classify.py --calibration calibration/qwen3.5-4b-inv5.json` adds `p_calibrated` to every
  event and as the last column of signatures.csv; `p_malicious` stays raw, so nothing downstream changes. Tested on
  inv6 with all verdicts cached: without the flag every output is identical to before (findings.md differs only in
  its title, which is the output folder name).
