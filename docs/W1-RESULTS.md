# W1 — the cloud analyzes an hour of the network at once (2026-11-04)

Kaden's idea: instead of judging hosts one at a time with no context, give the model a whole hour of the network to
analyze. Pre-registration: [W1-PREREG.md](W1-PREREG.md) (`7c02876`, before any batch call). Raw output:
[W1-RESULTS.txt](W1-RESULTS.txt). Code: `w1_build.py` (hourly profiles), `w1_run.py` (batching, cloud, evaluation),
`scripts/w1_mac.sh`. Ran on mac1 in `screen` (laptop-independent), ~5 h for 217 calls.

## Setup

The 300 seed-200 planted attacks the per-host teacher judged in R2c, each placed in its busiest hour (hidden plants
replace their host's line). The re-run with `--save-flows` reproduced the seed-200 set exactly (0 of 1,800 plants
differ, all six events). 34 hours across the six events, 26,000+ host-hours; each hour dealt round-robin into chunks
of <= 120 hosts (each chunk a cross-section of the hour, sorted by flows), <= 3 plants per chunk; 217 chunks sent.

## Results (283 plants evaluated; 13 chunks = 6 % gave no answer even at 32k tokens and are excluded, not scored 0)

| | per-host teacher (R1 / R2c) | **hour-batch analyst** |
|---|---|---|
| ordinary hosts flagged (hosts the rules don't alarm on) | 37 % (R1, per host) | **15 % [12–17]** per host-hour; **15.0 %** per host |
| all non-plant hosts flagged | — | 19 % [15–22] |
| recall on the same planted attacks | 81 % [72–88] | **73 % [66–80]** |

Paired recall difference (same plants): **−7.1 % [−17.3, +2.4]** — not significant. The two catch different attacks:
183 caught by both, 25 only by the hour-batch analyst, 45 only by the per-host teacher (together 89 %).

## Against the pre-registered claim — supported

- False-alarm share's 95 % CI (12–17 %) lies below the per-host teacher's 37 %. ✓
- Recall CI's upper bound (80 %) is within 10 points of the per-host teacher's 81 %. ✓

## What this says

1. **Context fixes most of the over-alarming.** Seeing every host of the hour, the model flags 15 % of ordinary
   hosts instead of 37 % — it can tell "unusual" from "normal for this network right now", which R1's isolated
   per-host judgements could not.
2. **For a small recall cost that isn't significant** (−7 points, CI includes 0), and the two views are
   complementary rather than one dominating.
3. **It is not cheaper.** Most chunks needed the 32k-token retry; 120 hosts per call means long reasoning (≈ 1.4 min
   per call with 4 in parallel; 13 calls never finished). Fewer calls ≠ fewer tokens.

## Deviations and caveats

- Output budget raised to 16k / 32k after the first chunks truncated at 8k / 16k (budget was not pre-registered);
  truncated chunks excluded and reported rather than scored as "nothing flagged".
- Chunking detail (round-robin cross-sections) was fixed in code before any call but is more specific than the
  pre-registration's wording.
- Per host, each ordinary host was seen in 1.7 analyzed hours on average (only chunks holding plants were sent), so
  a full day of hourly analysis could flag more hosts than 15 %. R1's 37 % is per host-day.
- Same synthetic plants as R4; the 37 % comparison point comes from R1's ordinary-host sample, not these exact hosts.
- mac1 holds a copy of `.env` (mode 600, `~/v8/w1/.env`) for these runs, with Kaden's OK.
