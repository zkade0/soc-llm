# Design decisions and their evidence

One line of decision, one line of evidence. "User" = explicit choice by the project owner in the session; "measured"
= number from RUNS.md / BAKEOFF.md / the session log; "not measured" = judgment only.

| # | decision | evidence / reason |
|---|---|---|
| 1 | MLX (mlx-lm) as the inference stack; exo dropped | User dropped exo. MLX ring over TB worked (RUNS R0). MLX vs Ollama speed: **not measured** here. |
| 2 | Big models pipelined across Macs, not tensor-parallel | Measured: Qwen3.8-27B 8.7 tok/s pipeline (3 Macs) vs 5.45 tok/s TP (2 Macs); TP pays a per-layer all-reduce over TB. |
| 3 | gpt-oss-20b one pipeline over 3 Macs, not one copy per Mac | Measured: 11.2 GB copy on a 16 GB Mac gets compressed when idle → 12.8 tok/s cold vs 44 warm, dropped SSH. |
| 4 | Own classifier server `qclassd` instead of `mlx_lm.server` | Measured: ~250 ms/request (full prompt re-read; Qwen3.5 cache not trimmable) → ~110 ms with a deep-copied prefix cache. |
| 5 | One forward pass at a time (GPU lock), no batching | Measured: 423 ms/event unbatched vs 696 ms at batch 8; prefill compute-bound (~300-350 tok/s for 4B, ~6% of memory bandwidth used). |
| 6 | One-token logprob scoring (P(1)/(P(1)+P(0))) instead of generated answers | Single forward pass, continuous score for ranking; gpt-oss experience showed answer-code bias (8/10 vs 10/10 when codes swapped) → debias option exists. |
| 7 | Qwen3.5-4B-4bit as production classifier | Measured: demo 10/10 (2B 8/10, 0.8B 5/10); bake-off AUC 0.997, nothing better (BAKEOFF.md), with the caveat that the prompt was tuned on it. |
| 8 | Verdicts per **signature**, not per event | Measured: Inv5 2.1M events → ~70k signatures; live replay 27,959 events → 470 LLM calls; v2 rerun of a whole day in 11 m 39 s. Cost: loses per-event context (e.g. SSH login miss). |
| 9 | Example text for a signature = its longest event text | Longest text tends to carry the most signal (e.g. a full tunnel query). Not measured against alternatives. |
| 10 | No aggregation of HTTP scans (each gobuster URL is its own signature) | User: "I don't see a benefit to fix it". Cost measured: gobuster = 43,124 of 70,691 signatures (61%), dominates LLM time and median p. |
| 11 | GPUs only; Neural Engine not integrated | User: "gpus only for now". A separate session measured ANEMLL Qwen3-4B on the ANE + GPU ≈ 5.0 events/s per Mac (≈2×) on mac3. |
| 12 | Work sharing: every Mac's follower uses all three classifiers | Measured Inv5 v1: saved ~2.5 h (projected ~16:30 finish → 13:58). |
| 13 | Gather events Mac-to-Mac over Thunderbolt, never through the MacBook | User requirement after v1's gather went through the MacBook (2 m 14 s); v2 gather 3 s. |
| 14 | Merge verdicts from several Macs with max p | Duplicates only arise from races; max is conservative for triage. Not measured. |
| 15 | 60 s windows for whole days, 5 s for live | Whole-day: fewer, richer CONN summaries; live: alert latency (p50 13 s measured). Window sizes not swept. |
| 16 | Prefill step 1024 (512 beyond ~90k tokens) | Measured: step 2048 hits the Metal GPU command timeout at ~45k tokens; 63k prompt at 1024: 109 s, no timeout. |
| 17 | `p_context` with whole-day max, weight 0.9, ≥5 distinct sigs ≥0.9, WEIRD excluded | Measured: lifted 17,323 → 9,102 → 3,352 signatures as rules tightened; fixes the SSH-login miss (0.13 → 0.89). Parameters chosen by inspection, not tuned against labels. |
| 18 | Explicit `ingest.zeek` instead of `local.zeek` | `detect-MHR` in local.zeek sends file hashes to Team Cymru over DNS. Measured cost: 4.4 s per pcap. |
| 19 | Thresholds: SSH guesses 10, SQLi requests 10 | One pcap ≈ 2-3 min; defaults (30 per 30 min, 50 per 5 min) would rarely fire per file. |
| 20 | Skip "boring" MIME types in FILE events | files.log had 79,693 records, mostly text/html/plain/json; the kept types include executables (22 x-dosexec). |
| 21 | Ignore tunnel.log | 4,710,896 records, all VXLAN on the capture fabric (10.1.3.x:4789). |
| 22 | Verdict cache per model + model-mismatch guard | A new model would otherwise silently reuse the 4B's verdicts. Prompt is not yet part of the key (FAIRNESS-PLAN.md). |
| 23 | `day.sh archive` keeps pcaps and verdicts | Rerun without re-download or re-classification (v2 ingest 80-180 MiB/s vs ~26 MiB/s download-bound). |
| 24 | Model swaps via `POST /load` and a queue running on mac1 | Measured: a MacBook-driven queue idled ~3 h during an SSH outage; mac1-local queue is SSH-independent. Swap takes 2-3 s. |
| 25 | gpt-oss-20b labels not used as ground truth | Measured inconsistency (RUNS R5): same host labelled three different roles; identical events labelled both ways. |
| 26 | Debiased scoring = average of A/B and B/A option orders | Removes position/letter preference; restored Llama AUC 0.967 → 0.992. Doubles cost. |
| 27 | python.org Python 3.12, not uv's Python | uv's Python is ad-hoc signed; SUU's firewall blocks its incoming connections silently. |
| 28 | Remote access: Tailscale SSH when Jamf disables Remote Login; never re-enable Remote Login around the policy | User stated SUU IT approves Tailscale SSH on these Macs (2026-09-23). |
| 29 | No `iogpu.wired_limit_mb` change | Largest single-Mac model ~7.5 GB < 12.7 GB default working set. |
