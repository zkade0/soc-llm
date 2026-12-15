# A2 — pre-registration: behaviour-first triage (written 2026-11-14, before the A2 cloud calls)

V8-PLAN.md A2: "make profile_triage (entity profile + content highlights) the default LLM input instead of lone
events; the per-signature pass becomes a cheap pre-filter. *Criteria:* catches every known inv5 actor at <= today's
cost, with fewer total LLM calls than the per-signature path."

**Path (`triage.py`).** Unit = host (flow_profile over the day, `bg_profiles.jsonl`). A host is queued for the cloud
if any cheap local signal fires: rules alarm, isolation forest top 5 %, the host's highest 4B verdict in the event's
top 5 % (the per-signature pass as pre-filter), or an attack-tool user agent (netmap.py's list). The cloud is
r1_teacher.py's per-host analyst, unchanged prompt; R1 verdicts on the same hosts are reused.

**Known actors.** netmap.py's `red` sources (inv5: 10.0.31.17, 10.193.62.197, 10.198.22.120, 10.198.226.77,
10.199.4.192). C2 servers are destinations, not sources, so they are not host units here; reported, not scored.
Hand-labelled malicious signatures are not used as actors: their 49 signatures come from 198 different sources
(shared beacons, DNS), so they do not define hosts.

**Primary (inv5).** Met if all 5 red sources are in the queue AND the cloud gives each p >= 0.5, with fewer cloud
calls and lower metered cost than the per-signature cloud tier (cloud on every signature: 70,691 calls; also below
A4's cascade at its smallest budget, 5 %: ~3,817).

**Secondary (all six events).** Same coverage and call counts per event; queue share of hosts.

**Seen before writing this (stated so nobody has to guess).** Queue membership was explored while designing the
triggers: an absolute 4B cut (calibrated >= 0.9) queued 56-68 % of hosts outside inv5, so it was made rank-based;
inv4's 101 gobuster rotating addresses were missed without the tool trigger, so it was added (netmap labels them red
from that same user agent — circular, so for those this measures "not lost", not "found"). With these triggers all
red sources of all six events are queued. Existing R1 verdicts already cover 3 of inv5's red sources (all >= 0.97);
10.198.22.120 and 10.199.4.192 have never been judged — the A2 calls decide the primary.
