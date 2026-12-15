# A3c — prompt, reasoning, or model? (2026-11-15)

Pre-registration: [A3c-PREREG.md](A3c-PREREG.md) (commit `fd9f0b7`, before the full run). Raw output:
[A3c-RESULTS.txt](A3c-RESULTS.txt). Code: `a3c.py`. Ran on mac1 (laptop-free) with servers on all three Macs; no
cloud calls.

## Result: the cloud's lead over the 4B was mostly the prompt

> **Update (A3d, same day):** the context prompt did **not** replicate against the cloud on the other five events
> (pooled 0.916 → 0.915). The gain below is real on inv5's hand labels — which are rich in scoring-engine sweeps,
> the exact confusion the paragraph explains — but it is not a general fix. See [A3d-RESULTS.md](A3d-RESULTS.md).

| arm (inv5, 199 labels, 49 malicious) | sample AUC | non-HTTP | HTTP | whole-day | s / signature |
|---|---|---|---|---|---|
| A — 4B one-token, production prompt | 0.761 | 0.518 | 0.865 | 0.974 | 0.69 |
| **B — 4B one-token + the cloud's context paragraph** | **0.831** | **0.802** | 0.858 | 0.973 | **0.35** |
| C — 4B, cloud prompt, brief reasoning (primary) | 0.834 | 0.774 | 0.868 | 0.976 | 2.57 |
| D — 9B, cloud prompt, brief reasoning | 0.744 | 0.538 | 0.851 | 0.953 | 6.84 |
| E — DeepSeek-V4-Pro-Qwen3.5-9B, reasoning | 0.786 | 0.661 | 0.874 | 0.956 | 5.69 |
| E — Gemma-4-E4B, reasoning | 0.804 | 0.671 | 0.860 | 0.977 | 2.83 |
| E — Gemma-4-12B | did not run (mlx_lm server: HTTP 404 for this architecture) | | | | |
| cloud (DeepSeek-Flash) | 0.868 | 0.810 | 0.914 | 0.985 | — |

**Primary (C − A): +0.073, DeLong p = 0.021 — supported.** C is within noise of the cloud (0.834 vs 0.868, p = 0.36).

**Secondary:**
- **B − A (prompt alone): +0.070, p = 0.029; non-HTTP 0.518 → 0.802, p < 0.001** — level with the cloud (0.810).
- C − B (reasoning, given the prompt): +0.003, p = 0.94 — **reasoning adds nothing**.
- D − C (9B vs 4B, both reasoning): −0.090, p < 0.001 — the 9B is *worse* (it over-flags; non-HTTP 0.538).

## What this says

1. **The 4B was never told what the scoring engine is.** One paragraph of domain facts (team ranges, the scoring
   engine's sweep pattern, red's toolset) closes the non-HTTP gap entirely, in one-token mode, at no extra cost.
   A3/A3b's "every local model is at chance on non-HTTP" was a prompt problem, not a model problem.
2. **Reasoning and size are not needed for this.** Brief reasoning matches the context-only prompt at 7× the time;
   the 9B is worse.
3. **Practical:** the production question should carry the context (arm B). It is a one-line change to
   `day_classify.py --question` — but B was a secondary comparison on one event, so it must be confirmed before
   adoption (below).
4. **What's left vs the cloud** is HTTP (0.86 vs 0.91) and the whole-day picture barely moves (0.973), because most
   of a real day is easy.

## Caveats

- One event, 199 labels. B was secondary; its effect is large (non-HTTP p < 0.001) but should be replicated.
- The context paragraph names the exact confusion that corrupted the original labels (40 of 89 "malicious" were the
  scoring engine): it is genuine, reusable domain knowledge for WRCCDC, but a new environment needs its own paragraph.
- Cloud verdicts on these labels used the same paragraph, so the cloud never had this advantage over the 4B — the
  earlier 4B-vs-cloud comparisons (R5, A4) partly measured a prompt difference.
- Gemma-4-12B did not run (the server cannot serve its `Gemma4Unified` architecture); the mlx server batches
  concurrent requests, so reasoning arms can vary slightly between runs.
