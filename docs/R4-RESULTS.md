# R4 — planted-attack evaluation, labels known by construction (2026-11-04)

V8-PLAN.md R4. Synthetic attacks, written as Zeek conn.log records, are planted into each event's **real** background
traffic and run through the **unchanged production detectors** (imported, not copied). Every planted instance is a
guaranteed positive, so recall needs no hand labels and no cloud stand-in. Tool: `plant.py` (harness),
`stats_ci.py` (CIs), `scripts/r4_run.sh` (laptop-independent run on one Mac).

## Design

- **6 attack types × 3 intensities × placement × 10 seeds × 6 events = 1,800 planted attacks** (~250k flows/event).
  | attack | low / med / high | notes |
  |---|---|---|
  | portscan | 30 / 100 / 1000 ports on one team host | burst (nmap speed) or slow (over 1 h), 50/50 |
  | sweep | one port across 10 / 30 / 100 team hosts | burst or slow |
  | bruteforce | 20 / 200 / 2000 SSH logins to one host | burst (hydra speed) or slow (over 2 h) |
  | exfil | 5 / 50 / 500 MB over 1–5 established sessions | to a new external address |
  | flood | 10 / 100 / 1000 MB unanswered UDP at one host | |
  | beacon | check-in every 300 / 60 / 30 s, jitter 0–100 %, 2–4 h | to a new C2 address |
- **Placement.** *fresh* = a new attacker address with nothing else (the easy case). *hidden* = inside a real team host
  whose own day is labelled normal — a compromised box, its real traffic dilutes the attack. Exfil and beacon are
  always hidden (they leave a team box).
- **Realism anchor.** Scan/sweep connection states are fitted to the real nmap scanner in inv5 (10.0.31.17, 3.0M
  flows: 95 % S0, 4 % REJ; answered probes SF/OTH/S1/RSTO/RSTR). An earlier draft that used RSTO for open ports made
  sweeps look "established" — caught by this check and fixed before any reported run.
- **Detectors:** `flow_profile.label()` (behaviour, whole-day per source), `beacon.beacon_to()` on the planted series,
  `events_lib.conn_events()` 60 s window kind (port-scan / host-sweep), and the 4B verdict on those CONN-SUMMARY
  events (new src-specific signatures scored by qclassd with day_classify.py's exact request; "normal" windows inherit
  the stored verdict of their service-mix signature, exactly as in production).

## Results — six events pooled, 95 % CI from an event-level bootstrap

Recall (share of planted attacks caught). *behaviour* = the expected label; *any label* = any non-normal label.

| attack | place | n | behaviour | any label | window | 4B (own sig) | beacon detector |
|---|---|---|---|---|---|---|---|
| portscan | fresh | 180 | 67 % [59–73] | 67 % [59–73] | 35 % [27–43] | 35 % [27–43] | |
| portscan | hidden | 180 | 18 % [9–28] | 18 % [9–28] | 28 % [21–36] | 28 % [21–36] | |
| sweep | fresh | 180 | 18 % [11–26] | 22 % [15–30] | 50 % [42–58] | 50 % [42–58] | |
| sweep | hidden | 180 | 4 % [1–9] | 47 % [35–58] | 28 % [21–36] | 28 % [21–36] | |
| bruteforce | fresh | 180 | *no label* | 43 % [34–51] | 0 % | 0 % | |
| bruteforce | hidden | 180 | *no label* | 12 % [4–20] | 0 % | 0 % | |
| exfil | hidden | 180 | 8 % [3–14] | 29 % [18–42] | 0 % | 0 % | |
| flood | fresh | 180 | 100 % [100–100] | 100 % | 0 % | 0 % | |
| flood | hidden | 180 | 32 % [22–44] | 54 % [46–63] | 0 % | 0 % | |
| beacon | hidden | 180 | 14 % [6–22] | 15 % [7–23] | 0 % | 0 % | **85 % [79–91]** |

By intensity (behaviour label; any label for bruteforce):

| attack | place | low | med | high |
|---|---|---|---|---|
| portscan | fresh | 0 % | 100 % | 100 % |
| portscan | hidden | 2 % | 15 % | 38 % |
| sweep | fresh | 0 % | 0 % | 53 % |
| sweep | hidden | 0 % | 2 % | 12 % |
| bruteforce | fresh | 0 % | 62 % | 67 % |
| bruteforce | hidden | 0 % | 20 % | 15 % |
| exfil | hidden | 0 % | 5 % | 20 % |
| flood | fresh | 100 % | 100 % | 100 % |
| flood | hidden | 22 % | 30 % | 45 % |
| beacon | hidden | 10 % | 10 % | 22 % |

Per event the pattern is the same (e.g. beacon detector 83–90 %, portscan 35–50 %, sweep 7–18 %): it is a property of
the detectors, not of one day.

**Mislabelled** (all events): bruteforce → `beacon/C2?` ×98, sweep → `scoring-engine?` ×84, exfil → `flood/DoS?` ×38,
flood → `scan?` ×32, flood → `exfil?` ×7.

**Background (false-positive side).** The background holds real red-team traffic, so there is no ground truth for
precision there; these are upper bounds. Per event the behaviour layer flags 12–107 sources `scan?`, 11–71
`beacon/C2?` (almost all team hosts), 0–10 `flood/DoS?`, 0–1 `exfil?`. The 4B scores **every** stored scan/sweep
CONN signature ≥ 0.5 in all six events (3,561 / 3,561) and 64–90 % of the ordinary `CONN normal` service-mix
signatures (inv5: 54 % of all background CONN windows).

## What this says

1. **Attacks inside a real host mostly vanish from the behaviour layer.** Fresh-address scans 67 % → hidden 18 %;
   floods 100 % → 32 %. The labels use whole-day *fractions* (failed-connection share, egress ratio), which a busy
   host's real traffic dilutes. Per-source-per-destination features would not dilute this way (input for S6/A2).
2. **There is no brute-force detector at conn level.** Brute force is caught only by accident, mostly as
   `beacon/C2?` (regular logins look periodic). Zeek's `SSH::Password_Guessing` notice is the real coverage and is
   not exercised by this conn-only harness.
3. **The beacon detector works; the beacon *label* does not.** `beacon_to()` finds 85 % of planted C2 series, but
   `beacon/C2?` needs the whole host to be concentrated (≤ 20 destinations), which a team box never is: 14 %.
4. **On connection summaries the 4B adds nothing.** It agrees with the window rule on every planted scan (255 / 255
   own signatures ≥ 0.5) and says yes to most ordinary windows too. Any 4B value is in the content events (HTTP,
   DNS, files, auth), not here — R5's baselines should measure it there.
5. **Low-intensity attacks are invisible to every detector** (30-port scans, 10-host sweeps, 20 logins, 5 MB exfil).

## Caveats

- Attack shapes other than scan states are my assumptions, not fitted to real traffic; planted traffic is cleaner
  than real attacks, so real-world recall is likely lower, not higher.
- The window/4B layer uses the planted flows only (the hidden host's own flows in that minute are not merged), so for
  hidden plants it is an approximation.
- Reproducing stored 4B verdicts: 53 / 60 inv5 CONN signatures rescore exactly with the longest example (as
  day_classify.py does); 7 differ (mean |Δ| 0.016 over the 60; list in `datasets/v8/invitationals5/conn_verdict_misses.jsonl`).
- Detectors were not tuned on these results; any fix (e.g. a brute-force label) must be judged on a fresh seed set,
  not on these plants.

## Reproduce

`./plant.py datasets/<event> --seeds 10 --llm <qclassd URL>` per event (or `scripts/r4_run.sh` on a Mac, ~8–14 min
per event incl. ~1,100–1,500 new 4B signatures at ~3.4/s), then
`./plant.py --summary datasets/v8/quals datasets/v8/invitationals{2,3,4,5,6}`. Peak memory 6.2 GB (inv3, 77.5M flows).

Outputs (local, gitignored): `datasets/v8/<event>/{plant_llm.txt,plant_results.json}`, `datasets/v8/r4_summary.txt` —
kept apart from each event's own directory, which is the presentation state.
