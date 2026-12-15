# G1 — pre-registration: other seasons (written 2026-11-17, after ingest, before any analysis)
V8-PLAN G1: "test whether the scoring-engine rule, the behavioural archetypes, and the 4B's judgment hold on
different teams and a different scenario; report AUC-vs-cloud and archetype recurrence per year."
**Data** (kept small for the archive's sake, downloaded one file at a time at <= 8 MB/s): 2024-02-17, VM host
"scruffy", 21 captures evenly across the day (0.8 GB, 12,403 events); 2025-02-08 qualifier, host "scruffy", 14 of
the 27 listed captures (1.3 GB, 14,977 events). Both are **VM-host captures** ("the only way to see traffic internal
to each host" — archive readme), a different viewpoint from 2026's. Team layout found by detect_net.py:
10.100.1xx.0/24 in both years (2024: 23 teams seen; 2025: 12), so zones/wrccdc.json applies unchanged.
**Measures** (`g1.py`): (1) the 4B vs the cloud's call (DeepSeek Flash, stratified --sample 300, the A3d / v7
method): AUC with bootstrap CI; **holds** if inside or above 2026's range (0.79–0.99). (2) archetype recurrence: do
scan?, scoring-engine? and beacon/C2? appear (they did in all six 2026 events). (3) traffic direction mix — expected
to show more internal (east-west) traffic than 2026, given the viewpoint. (4) AD attack kinds and host types,
descriptive. Known before writing: event counts only. The samples are small; per-year results are indicative.
