# R2 — weak supervision: independent signals vote, a label model weighs them (2026-11-04)

V8-PLAN.md R2. `r2.py` (stdlib, ~2 s) → raw output [R2-RESULTS.txt](R2-RESULTS.txt). No labels are used to fit
anything.

## Method (fixed before evaluation)

Six labelling functions vote per host (1 malicious / 0 benign / abstain): **rules** (alarm label → 1, scoring-engine
→ 0), **teacher** (cloud p ≥ 0.7 → 1, ≤ 0.3 → 0), **iforest** (R3, event top 5 % → 1, below median → 0), **tool**
(attack-tool UA seen → 1), **notice** (Zeek notice / alert → 1), **beacon** (≥ 1 periodic series → 1). Label model:
Dawid–Skene EM (class-conditional 3-way vote distributions), fitted on the real hosts of the R1 teacher sample across
all six events; plants never enter the fit.

Test: the 299 planted attacks the teacher also judged (R1). Each scorer alarms on the **same share of the host
population as the rules do** that day (2.0–5.7 %); the teacher sample is reweighted to the population (every alarm
host + 300 random others, each standing for |rest| / 300 hosts). Hosts tied at the cut-off get partial credit
(expected recall under random tie-breaking).

## What the label model learned

| LF | P(says 1 \| malicious) | P(says 1 \| benign) | note |
|---|---|---|---|
| rules | 0.54 | 0.00 | precise, abstains often |
| teacher | 0.71 | 0.23 | the over-alarming cloud (R1), now weighted as noisy |
| iforest | 0.22 | 0.00 | precise when it fires |
| beacon | 0.46 | 0.00 | treated as a strong signal |
| notice | 0.25 | 0.09 | |
| tool | 0.14 | **0.61** | **inverted**: profile_triage's tool list includes `curl` / `python-requests`, used by ordinary hosts and the scoring engine — the model learned it points to benign |

## Results — recall at the rules' own daily alarm rate (event bootstrap; paired differences on the same plants)

| scorer | recall |
|---|---|
| **label model** | **37 % [22–51]** |
| rules alone | 38 % [29–46] |
| teacher (cloud) alone | 16 % [9–24] |
| majority vote | 15 % [11–19] |

Label model − teacher **+21.3 % [+7.7, +34.4]**; − majority vote **+22.4 % [+9.5, +34.1]**; − rules −0.4 %
[−17.4, +15.9].

By attack (pooled): the label model is far better on **hidden** attacks — brute force 44 vs 7 %, port scan 41 vs
10 %, exfil 49 vs 27 %, beacon 39 vs 23 %, flood 79 vs 60 % — and far worse on **fresh** ones — flood 39 vs 100 %,
port scan 28 vs 77 %, sweep 0 vs 27 %.

## Against the R2 criterion

"The label model beats every single LF, including the cloud alone" — **met for the cloud (+21 %, significant) and
for majority vote; not met for the rules (tie)**.

## What this says

1. **Weighing voters by learned reliability rescues the noisy teacher**: +21 points over the cloud alone, at the same
   alarm volume, without a single label. It also down-weighted a voter that was wrong in a direction nobody had
   noticed (the tool list).
2. **The label model and the rules fail in opposite places.** The rules catch blatant fresh attackers (hard
   thresholds); the label model catches attacks blended into a real host, the gap R4 found. That makes them
   complementary rather than competing — an obvious next test is splitting the budget between them, on fresh seeds
   (choosing that combination after seeing this table would be fitting to the test).
3. Likely reason the label model misses fresh attackers: it learned "beacon series" as near-certain malicious, so
   busy team hosts with timers fill the budget. A beacon voter that requires the C2-style test (`beacon_to`, R4's
   85 % detector) instead of any periodic series is a principled fix.

## Caveats

- Fitted on the R1 teacher sample (≈ 2,500 hosts, alarm hosts oversampled), not the full population; the learned
  "malicious" class is whatever cluster EM finds (prior 0.51), not a verified one.
- 299 plants (30 per attack × placement): per-cell numbers are ±15–20 points.
- Same synthetic plants as R4.
