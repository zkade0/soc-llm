# R2b — pre-registration: rules + label model on fresh planted seeds (written 2026-11-04, before any fresh result)

Why: R2 found the label model and the rules fail in opposite places (label model better on hidden attacks, rules on
fresh ones). Combinations chosen after seeing that table must be tested on plants nobody has looked at.

**Fresh test set.** `plant.py --seed-offset 100 --seeds 10` on all six events (seeds 100–109; R4 used 0–9), same
attack grid, no other change → `datasets/v8/<event>/plant_results_fresh.json`. The teacher judges a stratified sample,
5 per (attack, placement) per event, as in R1 (`r1_teacher.py --plants 5 --tag _fresh`).

**Fixed scorers** (label model refitted exactly as in R2 on the real hosts; nothing tuned on fresh plants):
1. rules alone
2. label model (R2, unchanged)
3. **interleave**: the day's budget N is filled by alternating picks from (i) the hosts the rules alarm on and
   (ii) the label model's ranking, each list ordered by label-model posterior, skipping duplicates — an equal split
4. **label model without the beacon LF** (R2's suspected cause of missing fresh attackers)

**Metric and test.** Recall on the teacher-judged fresh plants at the rules' own population alarm rate (as R2);
event-level bootstrap CIs; paired differences vs rules alone. **Primary claim**: interleave ≥ rules alone. It counts
as supported only if the paired 95 % CI excludes 0. Everything else is reported as secondary, whatever it shows.
