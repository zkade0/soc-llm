# W2 — the hour-batch analyst as a voter in the label model (2026-11-15)

Pre-registration: [W2-PREREG.md](W2-PREREG.md) (2026-11-05, before any seed-300 plant existed; scorer `w2.py`
committed in `4b8739a` before the hour-batch calls finished). Raw output: [W2-RESULTS.txt](W2-RESULTS.txt).
Test set: seeds 300–309, all six events; per-host teacher on a stratified 300 plants (1 no-answer, inv4);
hour-batch analyst on **all 274 chunks** of the plant hours (13 gave no answer even at 32k tokens → abstain).

## Primary claim: not supported

Label model with the hour voter − rules alone, at the rules' own alarm rate: **+10.8 % [−0.8, +22.9]**
(46 % [36–56] vs 35 % [27–44]). The paired CI includes 0, narrowly.

| comparison (paired, at the rules' alarm rate) | difference | |
|---|---|---|
| **LM + hour − rules alone** (primary) | **+10.8 % [−0.8, +22.9]** | n.s. |
| LM + hour − LM, no hour (secondary) | +0.9 % [−3.1, +6.1] | n.s. |
| hour alone − rules alone (secondary) | −14.9 % [−25.5, −4.9] | worse ✓ |
| LM, no hour − rules alone (*post hoc*, R2c's question) | +10.0 % [−1.6, +21.7] | n.s. |

## What this says

1. **The hour voter adds nothing to the label model.** The model learns it is precise (says "malicious" for 49 % of
   attacks and 1 % of benign hosts), but what it catches, the rules and the per-host teacher already catch.
   +0.9 % is the whole effect.
2. **On its own, the hour view loses to the rules** (−15 %, significant). It is a careful but low-recall voter at
   this alarm budget.
3. **W1 replicates on fresh plants.** Hour-batch analyst vs per-host teacher on the same plants: recall 65 %
   [58–72] vs 78 % [71–84]; ordinary hosts flagged 19 % (16 % of those the rules don't alarm on) vs the teacher's
   37 % (W1: 73 % vs 81 %, 15 %). Seeing the hour together makes the cloud model far less jumpy, at a recall cost
   that is larger this time.
4. **Label model vs rules, a third fresh set.** Without the hour voter, +10.0 % [−1.6, +21.7] — with R2b
   (+10.4 %, ✓) and R2c (+4.5 %, n.s.), three sets all positive, one significant. The honest statement is unchanged:
   **parity with the hand-set rules, with a consistent positive trend** — reached without anyone writing thresholds.
5. **Where it helps (slices, not tested):** hidden port scans 58 % vs the rules' 10 %, hidden floods 69 % vs 47 %,
   hidden exfil 45 % vs 30 %. Worse on hidden beacons (10 % vs 23 %) — the label model has no beacon voter by design
   (R2b/R2c).

## Deviations (none touch the prompt, the chunking, the budgets or the metric)

- **Run on mac1 in `screen`** (`scripts/w2_mac.sh`, `.env` in `~/v8/w1`), laptop-independent.
- **TLS:** mac1's python.org and uv Pythons lack CA certificates (`CERTIFICATE_VERIFY_FAILED` on every call) →
  Homebrew `/opt/homebrew/bin/python3`.
- **Outage:** the first pass hit ~2 h of instant API errors (176 chunks failed in minutes). `w1_run.py` now retries
  each chunk up to 6 times with 1–16 min backoff and logs the error (`535c89a`); failed chunks were never cached, so
  the re-run simply asked them again.
- **Timeout 300 → 900 s** (2026-11-14 20:38) after inv4's 120-host chunks repeatedly exceeded 300 s of reasoning;
  0 errors after the change. No chunk ended in an error.
- **inv5's hours were built on the laptop** (mac1 holds 221 of its 665 conn.logs) and copied over.
- **inv5 per-host teacher:** 2 network errors on the first pass, retried to 50/50.
- **Unanswered chunks:** inv3 2, inv4 6, inv6 5 (of 274) stayed truncated at 32k tokens; their hosts abstain, as
  pre-registered. Hour-vote coverage: 96–100 % of plants, 69–87 % of the population sample.
- Post-hoc fourth comparison (LM, no hour − rules) appended after the run; the three pre-registered comparisons keep
  their bootstrap draws (output identical).

## Caveats

- The tool voter fires mostly on the label model's *benign* class (P = 0.61), as in R2 (curl / python-requests in
  the list): left as is, reported.
- Recall is on teacher-judged plants only (the label model needs the teacher's vote), reweighted to the population.
- Cost: 274 hour-batch calls, most at the 32k-token budget — fewer calls than per host, not fewer tokens (W1).
  $0 on the opencode-go subscription.
