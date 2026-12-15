# PIVOT — compromised defended host moving sideways (2026-11-16)

Pre-registration: [PIVOT-PREREG.md](PIVOT-PREREG.md) (commit `619553f`, before any detection result). Raw output:
[PIVOT-RESULTS.txt](PIVOT-RESULTS.txt). Code: `zones.py` + `zones/wrccdc.json` (defended ranges per network),
`pivot.py` (scan on the Macs' shares of the conn.logs + merge), `pivot_plant.py`. 177 M flows, six events.

## Result: criterion met — and the bigger finding is what the sensor cannot see

| | result | bar |
|---|---|---|
| planted pivots with a visible entry, caught | **82 %** [78–86] (334 chains, six events) | >= 80 % |
| real defended hosts flagged | **0 of 3,332** | <= 5 % |

By cell (pooled): cross-team pivots **100 %** whatever the entry; same-team pivots 100 % at k >= 3 and **0 % at
k = 1** (the rule needs two new destinations — by design); unseen-entry same-team 45 % (caught only because real
scanners had already touched nearly every host).

## What this says

1. **WRCCDC's captures barely contain east-west traffic.** Across 177 M flows there are only **46–748 internal
   pairs per event**, almost all DHCP / DNS / ICMP to each team's gateway; inv5 has no internal admin session at all
   and no cross-team traffic. The packet captures sit where traffic crosses the core, not inside team networks. A
   real red pivot inside a team would mostly never reach this sensor — **0 real flags is a visibility statement,
   not a clean bill of health.**
2. **The detector works where traffic is visible:** every planted cross-team pivot is caught, and same-team pivots
   from k = 3 up. The only design gap is a single lateral hop inside a team.
3. **"Reached by a hostile source" is nearly universal here** (98–99 % of defended hosts got an established
   connection from a scanner), so the entry condition adds little in WRCCDC; on a real network with fewer scanners
   it would matter more.
4. **For a real deployment (Kaden's modular goal):** the zones file carries over; the sensor must see internal
   traffic (a span port / TAP inside each segment, or host telemetry). That is a requirement this data cannot test.

## Notable real cases

- inv2: three team-110 hosts tried to reach `10.100.10.x` (RDP, 9443) — never established, almost certainly a typo
  for `10.100.110.x`; correctly not flagged.

## Caveats

- Planted chains are conn-level summaries (first / last time, ports, established) merged into the cache, not full
  conn.log records; the per-event detectors and the 4B were not run on them.
- Real-host flag rate is an upper bound on false positives only where traffic is visible.
