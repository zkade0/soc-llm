# A4 — pre-registration: the two-tier cascade (written 2026-11-14, before `cascade.py --eval` was ever run)

V8-PLAN.md A4: "Local 4B triages everything; the (now-calibrated) uncertain band + top-N go to the cloud
adjudicator ... *Criteria:* matches full-cloud AUC on inv5 within noise at a fraction of the calls."

**Data (no new calls).** The 199 corrected inv5 hand labels (49 malicious), which already carry both the 4B score and
the cloud (DeepSeek-Flash) verdict (R5 set B). A missing cloud verdict is scored 0.5, as in R5.

**Cascade.** p_cal = A1's weighted Platt (`calibration/qwen3.5-4b-inv5.json`). A budget = share of the day's scored
signatures (inv5: all of `signatures.csv`) sent to the cloud; a routed signature's score becomes the cloud's p, the
rest keep p_cal. Routing is fixed from the day's *unlabelled* score distribution:
- **band**: the budget's worth of signatures with p_cal nearest 0.5 (smallest |logit p_cal|);
- **band+top**: half the budget on the band, half on the highest p_cal.

Budgets: 1, 2, 5, 10, 20, 30, 50 %. Signatures with identical scores are routed together; the realised share is
reported next to the budget.

**Metric.** AUC on the 199 as drawn (primary, the hard cases) with a paired DeLong test against "cloud on every
signature"; whole-day AUC (R5's band re-weighting) and top-25 / top-49 precision reported alongside.

**Criterion ("within noise").** Smallest budget at which the cascade's sample AUC is no more than 0.02 below the cloud
on everything AND the paired DeLong test does not separate them (p ≥ 0.05). A4 is **met** if some budget ≤ 20 %
qualifies, i.e. at most a fifth of the calls. Reported whatever the outcome, per policy.

**Known caveats, stated in advance.** The calibrator was fitted on these same 199 labels; it is monotone, so it only
sets where "0.5" falls (raw ≈ 0.72), not the ranking. The labels were sampled stratified by 4B score band, so the
sample over-represents the band the cascade routes; the whole-day AUC corrects for that. One event.
