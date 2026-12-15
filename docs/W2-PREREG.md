# W2 — pre-registration: the hour-batch analyst as a voter in the label model (written 2026-11-05, before any
# seed-300 plant exists)

Why: W1 showed the hour-batch analyst flags far fewer ordinary hosts (15 % vs 37 %) and catches partly different
attacks than the per-host teacher (union 89 %). R2/R2b/R2c showed a label model rescues a noisy voter and that the
"any periodic series" beacon voter hurts. Stack them.

**Test set.** Seeds 300–309 (never used), all six events, `plant.py --seed-offset 300 --save-flows`. Per-host
teacher on a stratified 5 per (attack, placement) per event (`r1_teacher.py --plants 5 --tag _fresh3`). Hour-batch
analyst (W1 code, unchanged prompt, budgets 16k / 32k) on **every chunk** of every hour that holds one of those
plants, so the hosts of the population get hour votes too (not only chunks with plants).

**Voters.** rules, teacher (per host), iforest, tool, notice — as in R2, no beacon LF — plus **hour**: 1 if the
host scored >= 0.5 in any analyzed hour, 0 if analyzed and never >= 0.5, abstain if never in an analyzed hour or
only in truncated chunks. Label model: R2's Dawid–Skene, fitted on the real hosts only.

**Metric.** As R2: recall on the teacher-judged plants at the rules' own population alarm rate (teacher sample
reweighted to the population), event bootstrap, paired differences.

**Primary claim.** Label model with the hour voter − rules alone > 0, supported only if the paired 95 % CI
excludes 0. **Secondary:** label model with vs without the hour voter; the hour voter alone at the budget.
Reported whatever the outcome.
