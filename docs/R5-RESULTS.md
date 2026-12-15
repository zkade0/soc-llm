# R5 — baselines and error bars for per-signature triage (2026-11-04)

V8-PLAN.md R5. `r5.py` (stdlib, ~7 s) → raw output [R5-RESULTS.txt](R5-RESULTS.txt). Every number has a 95 %
bootstrap CI; model-vs-model claims use a paired DeLong test (`stats_ci.delong`). The planted-attack side of R5
(recall with CIs per attack type) is [R4-RESULTS.md](R4-RESULTS.md).

## What is compared

All methods see only what the 4B sees: each signature's example event text.

| method | what it is |
|---|---|
| **4B (cold)** | the deployed Qwen3.5-4B verdict, prompted, never trained |
| **cloud** | DeepSeek-Flash (only in B; in A it *is* the answer key) |
| **logreg** | logistic regression on the example's words, key=value pairs and type, trained on other events' cloud labels |
| **type prior** | share of cloud-malicious signatures per event type in the training events |
| **rule** | hand-set: attack-tool user agent (netmap.py list), Zeek NOTICE / Suricata ALERT, CONN port-scan / host-sweep |

Two test sets:
- **A — silver, leave-one-event-out.** ~500 cloud-labelled signatures per event (2,695 total; sampled stratified by
  event type). Trained baselines never see the held-out event. "AUC vs cloud" is agreement with the cloud, not truth.
- **B — hand labels.** The 199 corrected inv5 labels (49 malicious). Baselines trained on the five *other* events.
  These were sampled with equal counts per **4B score band** (label.py), so B reports both the AUC on the sample as
  drawn and the **whole-day** AUC (bands re-weighted to their real size, as `label.py score` does).

## A. Silver labels — AUC vs the cloud's call

| held out | n | cloud-mal | 4B (cold) | logreg | type prior | rule | DeLong 4B vs logreg |
|---|---|---|---|---|---|---|---|
| quals | 498 | 95 % | 0.988 [0.978–0.995] | 0.995 [0.988–0.999] | 0.670 | 0.940 | p = 0.08 |
| inv2 | 499 | 58 % | 0.863 [0.831–0.893] | **0.917** [0.891–0.939] | 0.650 | 0.712 | **p < 0.001 (logreg better)** |
| inv3 | 500 | 52 % | 0.793 [0.753–0.834] | 0.738 [0.695–0.783] | 0.647 | 0.533 | p = 0.05 |
| inv4 | 500 | 62 % | 0.851 [0.806–0.893] | 0.874 [0.832–0.913] | 0.647 | 0.514 | p = 0.05 |
| inv5 | 199 | 40 % | 0.665 [0.591–0.736] | 0.621 [0.541–0.705] | 0.460 | 0.476 | p = 0.16 |
| inv6 | 499 | 85 % | 0.986 [0.977–0.993] | 0.984 [0.976–0.992] | 0.723 | 0.929 | p = 0.64 |
| **pooled** | 2,695 | 68 % | **0.897** [0.885–0.909] | **0.904** [0.894–0.916] | 0.529 | 0.744 | **p = 0.11 (no difference)** |

The 4B column reproduces the deck's per-event numbers exactly (0.99 / 0.86 / 0.79 / 0.85 / 0.99, inv5 0.67), now
with intervals.

## B. Hand labels (inv5, 199) — AUC vs truth

| method | sample AUC | whole-day AUC | DeLong vs 4B (sample) | precision top 25 / top 49 |
|---|---|---|---|---|
| 4B (cold) | 0.758 [0.672–0.836] | 0.973 [0.939–0.991] | — | 84 % / 49 % |
| cloud | **0.868** [0.794–0.931] | 0.985 [0.969–0.995] | cloud +0.110, **p = 0.002** | 100 % / 71 % |
| logreg | 0.635 [0.552–0.717] | 0.869 [0.817–0.910] | 4B +0.123, **p = 0.001** | 24 % / 16 % |
| type prior | 0.560 [0.478–0.639] | 0.506 [0.479–0.535] | 4B +0.199, p < 0.001 | 36 % / 24 % |
| rule | 0.601 [0.521–0.676] | 0.917 [0.880–0.942] | 4B +0.157, p < 0.001 | 32 % / 33 % |

## What this says

1. **Against the cloud's labels, a 30-line logistic regression ties the 4B** (pooled 0.904 vs 0.897, p = 0.11) and
   beats it on inv2. So "4B agrees with the cloud" is not by itself evidence the 4B *understands* anything: the
   cloud's calls are largely predictable from surface words (tool names, status codes, ports).
2. **Against real labels the 4B clearly beats every cheap baseline** (+0.12 to +0.20 AUC, all p ≤ 0.001), and the
   cloud clearly beats the 4B (+0.11, p = 0.002). The order is cloud > 4B > rule / logreg > type prior. The
   logreg that tied on silver labels collapses on the hard hand-labelled cases (top-25 precision 24 % vs 84 %):
   it learned the cloud's easy patterns, not the judgement.
3. **"Whole-day" numbers flatter everyone.** Re-weighted to the real day, even the hand-set rule reaches 0.92 and the
   4B 0.97, because most of a day is attack-tool noise that any method catches. The sample AUC is the honest number
   for the cases that need judgement; both belong in any write-up, labelled.
4. The 4B's real value is on content (B), not on connection summaries (R4 finding 4) — consistent.

## Caveats

- One hand-labelled day (199 items, 49 malicious): CIs are wide; whole-day weights are large for sparsely labelled
  bands, so those CIs likely understate the true uncertainty.
- The hand labels were themselves corrected once (40 of 89 "malicious" were the scoring engine) and may still hold
  errors. DeLong on B is run on the sample, which was drawn using the 4B's own score band.
- Deviation: V8-PLAN.md names a random forest; logistic regression was used to keep the repo stdlib-only. A forest
  may do somewhat better on silver labels; the hand-label conclusion (cheap learners trained on cloud labels fail
  on hard cases) is the one that matters and is unlikely to flip.
- Not yet here: the **Suricata-alone** baseline (needs S1; inv4 + inv5 only) and R4-style CIs for Zeek's own
  notices.

## Reproduce

`./r5.py --out docs/R5-RESULTS.txt` (needs `datasets/<event>/{flash_preds.jsonl,signatures.csv,verdicts}` and inv5's
`labels.csv` + `labels_corrected.json`).

## Addendum (2026-11-04): exactly-0.5 cloud labels

`cloud_adjudicate.py` (like `profile_triage.py`) returns 0.5 when the reply has no `SCORE:` line, and its 1,200-token
output budget can be used up by the reasoning model before it answers. 234 of the 2,695 silver labels (8.7 %) are
exactly 0.5 — most plausibly no-answers, though a real 0.5 is possible. Here they counted as *malicious* (p >= 0.5).
Dropping them, 4B-vs-cloud agreement **rises**: inv5 0.665 -> 0.819, inv2 0.863 -> 0.932, inv3 0.793 -> 0.806,
inv4 0.851 -> 0.867, quals/inv6 ~unchanged; cloud vs the inv5 hand labels 0.868 -> 0.899 (only 5 of inv5's 37
exactly-0.5 items are truly malicious). So the published agreement numbers are conservative. Re-asking those items
with a larger budget (as r1_teacher.py does for profiles) would settle it.

