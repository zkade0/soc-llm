# W1 — pre-registration: the cloud analyzes an hour of the network at once (written 2026-11-04, before any batch call)

Idea (Kaden): instead of judging hosts one at a time with no context (R1's teacher flags 37 % of ordinary hosts),
give the model a whole hour of the network to analyze, so "suspicious" is judged against what everyone else is doing
that hour. The model analyzes; nothing is learned or carried between calls.

**Unit.** One compact line per source host per hour (flow_profile features over that hour, hosts with >= 5 flows),
all hosts of the hour in one prompt, chunked at <= 120 hosts (sorted by flows) when busier. Same model
(DeepSeek-Flash), same system framing as profile_triage.py plus: "you are given every host active in this hour;
compare them; return a score for each host you consider suspicious (others count as 0)".

**Test set.** The same 300 seed-200 planted attacks the per-host teacher judged in R2c (teacher_plants_fresh2.jsonl).
Each plant is placed in its busiest hour (a hidden plant replaces its host's line there); at most 3 plants per batch,
assigned in seeded order. Plant flows come from `plant.py --save-flows` re-run on seeds 200-209, which must reproduce
plant_results_fresh2.json exactly (checked before any call).

**Metrics.** (1) recall: plants scored >= 0.5; (2) false-alarm proxy: share of non-plant hosts in the same batches
scored >= 0.5, and that share restricted to hosts the rules do not alarm on; (3) the per-host teacher's numbers on the
same 300 plants for comparison. CIs by event bootstrap.

**Primary claim.** The hour-batch analyst flags a smaller share of ordinary hosts than the per-host teacher (37 % in
R1) while keeping plant recall within 10 points of the per-host teacher's on the same plants. Supported only if the
false-alarm share's 95 % CI lies below the per-host teacher's point estimate and the recall CI's upper bound is within
10 points or above. Reported whatever the outcome.
