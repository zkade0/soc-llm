# A2 — behaviour-first triage (2026-11-14)

Pre-registration: [A2-PREREG.md](A2-PREREG.md) (commit `4b8739a`, before the A2 cloud calls). Raw output:
[A2-RESULTS.txt](A2-RESULTS.txt). Code: `triage.py` (`--queue`, `--eval`) + `r1_teacher.py --sample/--out`.
Ranked list per event: `datasets/v8/<event>/a2_ranked.csv`.

## Path

Unit = host (flow_profile over the day). A host goes to the cloud if any cheap local signal fires — rules alarm,
isolation-forest top 5 %, its highest 4B verdict in the event's top 5 % (the per-signature pass, now a pre-filter),
or an attack-tool user agent. The cloud is R1's per-host analyst (profile + content highlights), unchanged; R1
verdicts on the same hosts were reused (101 of 344), the other 243 asked once (2 gave no answer).

## Primary (inv5): met

| | |
|---|---|
| queue | 344 of 3,615 hosts (9.5 %) |
| red sources in the queue | **5 / 5** |
| red sources the cloud flags (p ≥ 0.5) | **5 / 5** — ranks 2, 5, 6, 14, 16 of 344 |
| cloud calls | **344** (~$0.07 metered) vs 70,691 per signature ($14.85); A4's cascade at 5 %: ~3,817 |

The two red sources never judged before A2 — 10.198.22.120 (conn behaviour "normal") and 10.199.4.192 (behaviour
"scoring-engine?") — came back 0.99 and 0.98. **The behaviour rules alone would have missed both**: 10.199.4.192
was queued only by content (4B top 5 % + attack-tool UA), 10.198.22.120 by the isolation forest plus content. The
per-signature pass earns its place as a pre-filter.

## Secondary (all six events, queue only — no new calls outside inv5)

| event | hosts | queue | red sources queued |
|---|---|---|---|
| quals | 2,381 | 543 (22.8 %) | 4 / 4 |
| inv2 | 2,374 | 407 (17.1 %) | 11 / 11 |
| inv3 | 3,114 | 870 (27.9 %) | 7 / 7 |
| inv4 | 3,056 | 841 (27.5 %) | 104 / 104 |
| inv5 | 3,615 | 344 (9.5 %) | 5 / 5 |
| inv6 | 3,280 | 869 (26.5 %) | 3 / 3 |

Cloud verdicts for the other events' queues are prepared (`a2_todo.jsonl`, 357–710 hosts each) but not run.

## What this says

1. **Fewer, richer units work.** Every known inv5 actor is caught with 344 calls — 0.5 % of the per-signature
   path, 9 % of the cascade's cheapest budget.
2. **But the cloud over-alarms per host.** It flags 176 of the 344 queued hosts (51 %): 110 team hosts (49 with
   beacon/C2? behaviour — plausibly compromised boxes calling the C2 — 58 "normal", 3 scan?), 61 non-team hosts
   (45 "normal", 8 flood, 4 scan, 2 scoring-engine?) and the 5 red sources. Of the 68 scoring-engine? addresses the
   4B pre-filter queued, 62 score p ≤ 0.05 and 3 are flagged (one of them red source 10.199.4.192). This is R1's over-alarming again; R2's label model and W1's hour-batch view are the
   measured fixes, which is what W2 stacks.
3. **Queue share depends on the event** (9.5 % on inv5, 17–28 % elsewhere): the 4B top-5 % trigger ties in large
   blocks on events where many hosts share the same top signature score.

## Caveats

- Known actors are netmap.py's `red` sources, themselves rule-derived (attack-tool UAs, many alerts, huge fan-out):
  this measures "not lost", not "found something new" — especially inv4's 101 gobuster addresses (tool trigger).
- C2 servers are destinations, not host units; not scored here (10.234.234.234, netmap `c2`, is also a source and is
  flagged at rank 9).
- One event for the primary; queue triggers were designed while looking at queue coverage (stated in the
  pre-registration). The cloud verdicts — the open part — were not seen before the pre-registration.
