# R2b — rules + label model on fresh planted seeds: pre-registered test (2026-11-04)

Pre-registration: [R2b-PREREG.md](R2b-PREREG.md) (commit `156b694`), code committed before results (`ab79aab`).
Raw output: [R2b-RESULTS.txt](R2b-RESULTS.txt). Fresh test set: 1,800 new plants (seeds 100–109, R4 used 0–9);
the cloud teacher judged a stratified 300 (2 no-answers). Nothing was tuned on these plants.

## Results — recall at the rules' own daily alarm rate (event bootstrap; paired differences on the same plants)

| scorer | recall | vs rules alone |
|---|---|---|
| rules alone | 34 % [28–41] | — |
| label model (R2) | 30 % [18–44] | −4.1 % [−17.5, +10.7] |
| **interleave** (primary) | 28 % [15–40] | **−6.7 % [−20.0, +7.0]** |
| **label model, no beacon LF** | **45 % [34–55]** | **+10.4 % [+2.1, +19.5]** |
| teacher (cloud) alone | 15 % [7–24] | |
| majority vote | 15 % [11–20] | |

Also: label model − teacher +15.0 % [+4.9, +24.3]; − majority vote +15.2 % [+3.7, +26.3]; no-beacon LM − LM
+14.5 % [+1.1, +26.9].

By attack, the no-beacon label model keeps the rules' wins on fresh attackers (flood 100 %, port scan 76 % vs 67 %,
sweep 30 % = 30 %) and adds hidden ones (flood 70 vs 47 %, port scan 41 vs 10 %, exfil 41 vs 17 %, brute force
25 vs 17 %); it is behind on hidden beacons (18 vs 13 % rules, 26 % with the beacon LF).

## Verdict

- **Primary claim (interleave ≥ rules alone): not supported** (−6.7 %, CI includes 0, point estimate negative).
  Why: the rules' half of the budget is ordered by label-model posterior, which ranks fresh floods low, so they fall
  outside the half-budget (fresh flood 33 % vs 100 %).
- **Secondary, as pre-registered: the label model without the beacon LF beats the rules (+10.4 %, CI excludes 0) and
  the full label model (+14.5 %).** Dropping the beacon LF fixes exactly the failure R2 predicted. Because it was a
  secondary scorer, it should be confirmed once more on another fresh seed set before it becomes a headline claim.
- **R2 replicates on fresh seeds**: the label model beats the cloud alone and majority vote by ~15 points and ties
  the rules.

## What this says

Six cheap, independent signals combined by a label model — with no labels and no hand-tuned weights — reach 45 % of
planted attacks at the same alarm volume where the hand-set rules reach 34 % and the cloud model alone 15 %. The one
voter that hurt ("any periodic series" as beacon evidence) was too broad; R4's C2-style detector (85 % on planted
C2) is the principled replacement, to be added and tested the same way.

## Caveats

Same as R2 (fitted on the R1 teacher sample; synthetic plants; ±15–20-point per-cell CIs). The fresh set reuses the
same attack generator, so it tests generalisation to new draws, not to new kinds of attack.
