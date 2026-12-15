# A3c — pre-registration: prompt, reasoning, or model? (written 2026-11-15, before any A3c full run)

A3/A3b: no local model beats Qwen3.5-4B in one-token mode, and all are at chance on non-HTTP events where the cloud
reaches 0.81 from the same event text. The cloud differs in three ways: (1) its prompt carries domain context (the
scoring engine, the team ranges, what red does); (2) it reasons before answering; (3) it is a much larger model.
A3c separates (1) and (2) for local models.

**Arms** (all on the 199 inv5 hand labels, same event text as production and the cloud):
- **A** — Qwen3.5-4B one-token, production prompt (A3's run; its better menu AB, 0.761 — the harder bar).
- **B** — Qwen3.5-4B one-token, the cloud's domain-context paragraph prepended to the production question (qclassd).
  Isolates the prompt.
- **C** — Qwen3.5-4B with the cloud's exact system + user prompt, *thinking off*, brief visible reasoning ending in
  `SCORE: p`, max 1,200 tokens (the cloud's cap), temperature 0, parsed exactly like `cloud_adjudicate.py`
  (unparsed → 0.5, counted). Adds reasoning to the prompt. (`mlx_lm server`.)
- **D** — C with Qwen3.5-9B.
- **E** (exploratory) — C with A3b's next-best: DeepSeek-V4-Pro-Qwen3.5-9B, Gemma-4-12B, Gemma-4-E4B.

**Primary.** C − A, sample AUC, paired DeLong; supported if C is higher with p < 0.05.

**Secondary.** Non-HTTP AUC for every arm (where the gap is); B − A (prompt alone); C − B (reasoning given the
prompt); D − C (size with reasoning); C vs the cloud; whole-day AUC; seconds per signature and unparsed count.
E arms are descriptive (no decision).

**Pilot (seen before writing this).** Two non-HTTP labels with thinking ON: the 4B overthinks (> 4,096 tokens,
~80 s each, no answer) — impractical, so thinking stays off. Four non-HTTP labels with arm C's setup: 2–4 s each,
scores 0.00/0.05 for two malicious and 0.00/0.15 for two benign sweeps (one-token 4B had given the benign sweeps
0.92). These four are part of the 199; no other A3c verdict was seen.

**Caveats.** One event, 199 labels. Temperature 0 but the mlx server batches concurrent requests, so outputs may vary
slightly run to run. The cloud's context paragraph was written for the cloud, not tuned for the 4B.
