# PIVOT — pre-registration: detecting a compromised defended host moving sideways (written 2026-11-16, before any detection result)

Kaden's idea: know which machines are the defended ones (configurable per network: `zones.py`, `zones/wrccdc.json`)
and catch red pivoting — getting into one machine, then moving machine to machine inside. No per-event detector or
the 4B can see this: each lateral connection looks like ordinary admin traffic on its own. It is a per-host
SEQUENCE.

**Facts per defended host** (`pivot.py facts`): first established contact from a hostile source (netmap red / c2,
attack-tool user agents, failure-dominated scanners — all outside the defended zones); afterwards, how many defended
hosts it newly connects to on admin ports (22, 23, 88, 135, 139, 389, 445, 636, 1433, 3306, 3389, 5432, 5900, 5985,
5986), established; connections into another unit (team).

**Rule (fixed now).** Flag a host if (a) it was reached by a hostile source and afterwards made established
admin-port connections to >= 2 defended hosts it had not contacted before that moment, or (b) it made any
established admin-port connection into another unit.

**Planted chains** (`pivot_plant.py`, labels by construction): a real defended host whose own day is "normal";
entry known (a hostile source connects, established, at t0) or unseen (no inbound trace); after 2 min / 30 min / 3 h,
established admin connections to k = 1 / 3 / 10 defended hosts it never contacted, same unit or another unit.
2 × 2 × 3 cells × 10 seeds per event, all six events.

**Primary.** Pooled over events: recall on known-entry plants >= 80 %, with the share of REAL defended hosts flagged
<= 5 % (event-cluster bootstrap; real hosts are an upper bound on false positives — the day holds real red activity).

**Expected by design (stated now, not a finding later):** unseen-entry + same-unit pivots are invisible to this rule
(no hostile contact, no unit boundary); k = 1 same-unit pivots fail (a) (needs >= 2). Cross-unit pivots are caught
whatever the entry. Reported per cell.

**Secondary.** Per-cell recall; the real flagged hosts listed and inspected (are they red pivots, admins, or
scoring/infrastructure?); flag rate by event. Then (separate step) the host's pivot facts become part of A5's
verified-facts line and an R2 voter.

**Seen before writing this.** inv5's scan counts only (flows, hostile-source count, defended hosts with internal
connections); no host's facts or flags.
