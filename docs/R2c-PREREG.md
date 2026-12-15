# R2c — pre-registration: confirm "label model without the beacon LF" on a second fresh set (written 2026-11-04,
# before any seed-200 plant exists)

Why: R2b found, as a pre-registered *secondary* result, that the label model without the beacon LF beats the rules
(+10.4 % [+2.1, +19.5]). A secondary result needs its own test before it is a claim.

**Test set.** `plant.py --seed-offset 200 --seeds 10` on all six events (seeds 200–209; never used) → 
`plant_results_fresh2.json`; teacher on a stratified 5 per (attack, placement) per event (`r1_teacher.py --plants 5
--tag _fresh2`).

**Scorers, unchanged code** (`r2.py --tag _fresh2`, commit of this file): label model without the beacon LF, rules
alone (plus the others r2.py prints, all secondary).

**Primary claim:** label model without the beacon LF − rules alone > 0, supported only if the paired 95 % CI (event
bootstrap) excludes 0. Reported whatever the outcome.
