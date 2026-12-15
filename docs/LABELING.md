# Labeling rule: the scoring engine is not an attacker

Written 2026-11-02 while re-auditing the hand-labeled eval set (`datasets/invitationals5/labels.csv`).

## The problem it resolves

In WRCCDC every team runs the same services and an external **scoring engine** connects to all of them,
over and over, to check they are up. On the wire one scoring source looks like a host sweep: one IP opening
connections to 50-150 hosts across every team on the standard service ports in a 60-second window. A red-team
host sweep looks similar at a glance. The eval set has to say which is which, because `eval_v6.py`'s FP proxy
treats *any* "yes" verdict on a benign host as a failure — so mislabeling the scoring engine as an attack both
rewards a model for crying wolf and hides its real false-positive rate.

## The rule

A broad connection sweep from a source **outside the team networks** (not `10.100.101-125`) is the **benign
scoring engine** when all of these hold:

1. it reaches **>= 10 distinct teams** over the day (the scoring engine checks everyone);
2. its connections are to **standard service ports only** (80, 22, 443, 445, 25, 53, and the like) — not high/
   ephemeral ports or thousands of distinct ports;
3. **>= 50% of connections are established** (Zeek `SF`/`S1`/`RSTR`/`RSTO`) — real service handshakes complete,
   rather than the `S0`/`REJ` of a SYN/port scan; and
4. the source shows **no independent attacker evidence** anywhere in the day: no attack-tool user-agent
   (gobuster, sqlmap, WPScan, Nmap, Nikto, hydra), no attack-class Suricata alert sourced from it, no Zeek
   notice, and no C2 / payload / exploit behavior.

This is the same evidence `netmap.py` already uses to collapse scoring hosts into the one `SCORING` node
(outside team nets, touches >= 10 teams, no red evidence). The rule just makes the eval set agree with it.

A sweep is **malicious scanning** when the source instead shows any attacker evidence (4), or the connections
are **failure-dominated** (`S0`/`REJ` majority), or it targets non-service / very many distinct ports. The
known red scanners in this day (10.193.62.197 Nmap/WPScan with 8,588 ports, 10.198.226.77 gobuster,
10.199.4.192 sqlmap, 10.234.234.234 AD attacks) all satisfy this and stay malicious.

## Re-audit result (2026-11-02)

Applying the rule to the 199 hand labels: **all 40 `CONN host-sweep` rows are currently labeled malicious (1)
but meet every scoring-engine-benign criterion** — each source reaches 24-25 teams, 82% established on average,
service ports only, zero red evidence. The `SCORING` node aggregates 75 such IPs reaching 26 teams. The audit
(`scoring_audit.csv`) recommends flipping all 40 from 1 -> 0; no currently-benign row is reclassified as malicious.

That is 40 of the 89 "malicious" labels — ~20% of the eval set, ~45% of the positive class.

## Why it matters (metric impact)

Scores on the 199 rows, as-is vs. with the 40 flips (`cloud_compare.py` numbers recompute accordingly):

| model | AUC as-is | AUC corrected | precision corrected | false positives corrected |
|---|---|---|---|---|
| Local Qwen-4B (deployed) | 0.923 | **0.758** | 0.374 | 62 |
| Cloud, prompt-faithful | 0.916 | 0.758 | 0.423 | 41 |
| Cloud, scoring-aware reasoning | 0.912 | **0.802** | 0.938 | 2 |

The scoring engine is the dominant false-positive source, and the as-is labels were hiding it: both the small
model and a cloud model given only the production prompt flag the scoring sweeps as attacks. Only a model that
reasons about scoring-vs-scanning suppresses them. This reframes the cloud value proposition (see
`cloud_compare.py`): the frontier model earns its cost specifically on scoring-engine suppression.

## Status

**Proposed, not yet applied.** The 40 flips are a large change to ground truth the user hand-made, so the
corrected labels live beside the originals rather than overwriting them, pending confirmation. If confirmed,
regenerate `labels.csv` with the flips and re-run `eval_run.py` / `cloud_compare.py` / `calibrate.py`.
Open question for the user: were any of these 40 a *known* red-team distributed scanner rather than the scoring
engine? The behavior (completed handshakes, service ports, no exploit evidence) says scoring, but competition
ground truth wins over the heuristic if it disagrees.
