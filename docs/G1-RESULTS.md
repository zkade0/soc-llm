# G1 results — other seasons (2026-11-17; pre-registration G1-PREREG.md; raw: G1-RESULTS.txt)

| | 2024-02-17 (21 captures) | 2025-02-08 qualifier (14 captures) | 2026 (six events) |
|---|---|---|---|
| events / host profiles | 12,403 / 94 | 14,977 / 81 | 2.1 M+ per day |
| **4B vs the cloud's call (AUC)** | **0.773 [0.707–0.832]** (298 sigs, 232 cloud-malicious) | **0.735 [0.669–0.794]** (300, 222) | 0.79–0.99 |
| archetypes | scan 10, scoring-engine 5, beacon 0 | scan 14, scoring-engine 0, beacon 0 | all three in all six |
| internal (team machine ↔ team machine) share of flows | 4.8 % | **29.3 %** | ~0 |
| AD calls (ad_detect) | recon 2, Netlogon 1, remote exec 1 | recon 9, **Kerberoast (RC4) 6**, admin share 4, Netlogon 1 | DCSync in all six |

**Criterion ("holds if inside or above 2026's range") — not met.** Both years sit just below 2026's lowest event (2024's
CI overlaps it). Scans recur; the scoring-engine archetype appears in 2024 only; no beacons in either sample. The
samples are small (one VM host, 14–21 captures), and the cloud calls ~75 % of the sampled signatures malicious (as in
quals / inv6), so these are indicative, not definitive.

**New: the inside view.** The 2024 / 2025 archives are captured on each VM host before the team firewall's NAT, so
team machines appear at their inside addresses (192.168.220.0/24, `zones/wrccdc_vmhost.json`). 2025 has 122,259
inside-to-inside flows (29 %; 113 k of them SMB to one host, .5) — the east-west traffic 2026's outside-the-firewall
captures never show (PIVOT-RESULTS). Kerberoasting (6 RC4 ticket requests) appears in 2025; the whole 2026 season had one.
Next: run pivot.py / host_os on the inside view, and a larger 2025 sample.
