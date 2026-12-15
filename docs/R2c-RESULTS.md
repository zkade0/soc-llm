# R2c — confirmation test of the no-beacon label model on a second fresh set (2026-11-04)

Pre-registration: [R2c-PREREG.md](R2c-PREREG.md) (commit `22c068a`, before any seed-200 plant existed). Raw output:
[R2c-RESULTS.txt](R2c-RESULTS.txt) — note its "PRIMARY" marker is R2b's (interleave); R2c's primary is the
no-beacon line. Test set: seeds 200–209, 1,800 plants; teacher on a stratified 300 (0 no-answers).

## Primary claim: not supported

Label model without the beacon LF − rules alone: **+4.5 % [−4.2, +12.8]** (45 % [35–55] vs 40 % [33–47]). Same
direction as R2b (+10.4 % [+2.1, +19.5]) but the CI includes 0. Conclusion: **the no-beacon label model is at least
as good as the hand-set rules at equal alarm volume — not shown to be better.**

## What replicated (R2 → R2b → R2c, three independent plant sets)

| comparison (paired, at the rules' alarm rate) | R2 | R2b | R2c |
|---|---|---|---|
| label model − cloud alone | +21.3 % ✓ | +15.0 % ✓ | +13.7 % ✓ |
| label model − majority vote | +22.4 % ✓ | +15.2 % ✓ | +15.5 % ✓ |
| no-beacon LM − label model | — | +14.5 % ✓ | +13.6 % ✓ |
| no-beacon LM − rules | — | +10.4 % ✓ | +4.5 % (n.s.) |
| interleave − rules | — | −6.7 % (n.s.) | −11.3 % ✓ (worse) |

✓ = paired 95 % CI excludes 0.

## What this says

- **Solid:** combining cheap independent signals with a label model (no labels) recovers far more than the cloud
  model alone or a naive vote — the R1 over-alarming teacher becomes useful once its reliability is learned.
- **Solid:** "any periodic series" is a bad beacon voter; removing it helps every time.
- **Not established:** beating the hand-set rules. Two fresh sets give +10.4 % and +4.5 %; the honest statement is
  parity with a positive trend. The rules are the best single signal; the label model matches them without anyone
  writing thresholds — the point for new environments where nobody has tuned rules yet.
- **Settled negative:** splitting the budget between rules and label model (interleave) is worse than the rules.
