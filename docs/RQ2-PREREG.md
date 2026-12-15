# RQ2 — pre-registration: weight × KV-cache quantization for the local 4B (2026-11-30)

Written and committed **before any RQ2 run**. Code: `rq2.py` (harness), `qclassd.py` (`POST /load {"kv_bits"}`).
Proposal RQ2: *what is the impact of weight quantization (Q4, Q8, FP16) and KV-cache quantization (FP16, Q8, Q4) on
local model detection accuracy and false-positive rate, particularly for long-context log analysis?*

## Design

- **Model:** Qwen3.5-4B, the production local model. Weights are 4-bit (`mlx-community/Qwen3.5-4B-4bit`, production),
  8-bit (`mlx-community/Qwen3.5-4B-8bit`) and 16-bit (`mlx-community/Qwen3.5-4B-bf16`, or else the original BF16
  `Qwen/Qwen3.5-4B`).
- **KV cache:** full precision (production), 8-bit, or 4-bit. The cache is quantized with mlx_lm's `to_quantized`
  (group size 64) right after the shared prompt prefix, so both prefix and event are held quantized. Qwen3.5's
  linear-attention layers keep their recurrent state unquantized, because they have no KV cache.
- **Grid:** 3 × 3 = 9 configurations on 16 GB M2 Pro Mac minis, served by `qclassd.py` and driven over HTTP from the
  laptop.
- **Short arm (the production task):**
  - Data: the 199 corrected inv5 hand labels (49 malicious).
  - Harness: A3's exactly, the same question and event text, menus D (1/0) and AB (both option orders, averaged).
  - **Menu AB is primary.** It is the debiased production method, and A3 found it the best menu.
- **Long arm (long context):** a needle test.
  - Windows at 1k, 4k and 16k tokens (about 4 characters per token). Each window is filled with inv5 events the 4B
    scored below 0.05 and that are not hand-labelled, plus **one** hand-labelled event at a random position. That
    event is malicious in 10 windows and benign in 10 per size.
  - Question: "does this window contain attacker activity?", menu D, one pass.
  - The same windows are used for every configuration (seed 1, `datasets/v8/rq2/windows.json`).
  - Memory probe: one window each at 32k and 64k tokens. Out-of-memory is recorded, and larger sizes are skipped for
    that configuration.

## Primary hypotheses

Both test "no meaningful loss" against the production configuration `w4-kvF`, on sample AUC with menu AB.

- **P1 (weights):** `w16-kvF` − `w4-kvF`.
- **P2 (KV cache):** `w4-kv4` − `w4-kvF`.

Decision rule for each:
- **No meaningful loss** if the lower bound of the 95 % paired bootstrap CI of ΔAUC (2,000 resamples) is above
  **−0.03**.
- **Significant loss** if the whole CI is below 0 and the Holm-corrected paired DeLong p is < 0.05 (Holm over the two).
- Otherwise **loss not ruled out**.

## Secondary (descriptive, no correction)

- Every other configuration against `w4-kvF`: ΔAUC, CI, DeLong p.
- Whole-day AUC (band-weighted).
- P / R / F1 / FPR at a 0.5 threshold (the proposal's metrics).
- Seconds per signature.
- Peak memory, measured after load and warm-up, while classifying.
- Long arm: AUC per size per configuration, seconds per window, and the largest window that fits in memory.

## Known limits, stated now

- **One day, 199 labels.** The CIs are wide. Scores from the same model at different precisions are highly
  correlated, so paired CIs should be much narrower, but a −0.03 margin may still not be reached. That would be
  reported as "loss not ruled out", not as a loss.
- **The long arm is a controlled probe, not a realistic SOC window.**
  - Filler is chosen by the 4B's own low score, so it is easy filler.
  - With n = 20 per size, it can show a collapse but not small differences.
  - It answers whether precision limits hurt the model's ability to find one bad event in a long context.
- **A3b already measured `w8-kvF` vs `w4-kvF`:** 0.754 vs 0.761, n.s. That run used the same harness, so it is a
  sanity check, not new evidence.
- **The local working copy of `qclassd.py` must be deployed to each Mac** (`~/qclassd.py`) before the run. The
  deployed copy predates `kv_bits`.

## Deviations (logged before any configuration was run)

- **2026-12-06, filler cutoff.** `rq2.py` picked long-arm filler as signatures with a 4B score below 0.05, but only
  5 of inv5's 70,691 signatures score that low (minimum 0.037), so every window would have repeated the same 5
  lines. The cutoff is now 0.2 (`FILLER_P`), about the lowest-scored 10 %: 6,950 filler events, 5,343 distinct lines
  across the 62 windows. This matches the pre-registered rule ("filler is chosen by the 4B's own low score"). Fixed
  before any model saw a window; the windows file was rebuilt with the same seed (1).
- **2026-12-06, one Mac, harness on the Mac.** Only mac2 (StuMac02) was available, and the laptop could not stay on.
  So the whole grid runs on mac2 (identical M2 Pro, 16 GB hardware), and the harness runs on mac2 itself, against
  `http://127.0.0.1:8097` instead of over the LAN. Same code, configurations and data; it only removes network
  latency from the timing columns, which were not primary.
- **2026-12-07, run 2 (after run 1, before looking at the long arm's AUCs in detail).** Run 1 (all nine
  configurations, 07:10-09:40 on mac2) gave both primaries, which stand as pre-registered. But its long arm hit
  out-of-memory at 16k tokens in every configuration, always asking Metal for the same 36.7 GB whatever the weight or
  KV precision: `qclassd.py` sent a whole text through the model in one pass, so the full L x L attention scores, not
  the KV cache, set the limit. The long arm therefore measured the harness, not KV quantization. Run 1's peak-memory
  column was also set by the 4k windows, not by the production task.
  - Fix: texts over 2,048 tokens now go through the model in 512-token chunks (chunked prefill, as `mlx_lm`'s own
    generation does); shorter texts, which include every production and short-arm text, are computed exactly as
    before. `rq2.py` now also records the short arm's peak memory on its own (`peak_short_gb`).
  - A spot check on mac2 (w4-kvF) after the fix: 16k tokens in 5.5 GB / 101 s, 32k in 7.7 GB / 234 s.
  - Run 2 repeats the whole grid with the fix into `datasets/v8/rq2b/` (same windows file, seed 1). Run 1's files stay
    in `datasets/v8/rq2/`. The primaries are decided on run 1; run 2's short arm should reproduce run 1's (a check
    that the runs are deterministic), and run 2 supplies the long arm and the memory columns.
- **2026-12-07, real window sizes (measured during run 2, from the windows file, not the results).** `build_windows`
  sized windows at ~4 characters per token, but this network-event text averages ~1.9, so the windows are about
  twice their nominal size. Counted with the model's own tokenizer: "1k" = 2,120-2,389 tokens, "4k" = 8,219-8,680,
  "16k" = 33,080-33,821, the "32k" probe = 66,364 and the "65k" probe = 135,231. The windows themselves are unchanged
  (same file in both runs); results are reported at the real sizes. Because the "1k" windows exceed 2,048 tokens,
  run 2 chunked them too, so run 1 and run 2 differ slightly there (half-precision rounding), while the short arm,
  which is never chunked, reproduced run 1 exactly.
