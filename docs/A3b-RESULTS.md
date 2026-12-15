# A3b — every model that fits a 16 GB Mac vs Qwen3.5-4B (2026-11-15)

Pre-registration: [A3b-PREREG.md](A3b-PREREG.md) (commit `698b09e`, before any A3b run). Raw output:
[A3b-RESULTS.txt](A3b-RESULTS.txt). Code: `a3b.py` (harness = A3's `a3.score`). 13 models over three Macs in ~1 h;
no cloud calls.

## Result: Qwen3.5-4B stays — nothing beats it

No challenger beats the 4B after the Holm correction (pre-registered rule). The best two are +0.034 AUC and not
significant even before correction; five are significantly *worse*.

| model (best menu) | sample AUC | Δ vs 4B (Holm p) | whole-day | non-HTTP | HTTP | time vs 4B |
|---|---|---|---|---|---|---|
| Gemma-4-12B (AB) | 0.795 | +0.034 (0.59) | 0.978 | 0.491 | 0.897 | 2.7× |
| DeepSeek-V4-Pro-Qwen3.5-9B (D) | 0.795 | +0.034 (0.38) | 0.980 | 0.523 | 0.896 | 1.8× |
| Gemma-4-E4B (D) | 0.775 | +0.014 (1.0) | 0.981 | 0.457 | 0.891 | 1.1× |
| MiMo-V2.6-Distill-Qwen-9B (AB) | 0.766 | +0.006 (1.0) | 0.976 | 0.492 | 0.885 | 1.7× |
| **Qwen3.5-4B (AB) — reference** | **0.761** | — | 0.974 | 0.518 | 0.865 | 1.0× |
| Qwen3.5-9B (AB) | 0.760 | −0.000 (1.0) | 0.980 | 0.474 | 0.894 | 1.8× |
| Qwen3.5-4B 8-bit (AB) | 0.754 | −0.007 (1.0) | 0.975 | 0.507 | 0.865 | 1.0× |
| Gemma-4-26B-A4B REAP-14B (AB) | 0.733 | −0.027 (1.0) | 0.975 | 0.410 | 0.889 | 1.3× |
| Nemotron-3-Nano-4B (D) | 0.673 | −0.088 (0.014) ✗ | 0.924 | 0.407 | 0.895 | 1.0× |
| Ministral-3-14B (D) | 0.666 | −0.095 (0.017) ✗ | 0.887 | 0.450 | 0.867 | 2.7× |
| Qwen3-4B-Instruct-2507 (AB) | 0.662 | −0.099 (0.039) ✗ | 0.882 | 0.493 | 0.900 | 0.9× |
| Ministral-3-8B (D) | 0.633 | −0.128 (0.004) ✗ | 0.871 | 0.464 | 0.861 | 1.7× |
| Gemma-3-12B (AB) | 0.631 | −0.130 (0.024) ✗ | 0.788 | 0.586 | 0.744 | 2.7× |
| gpt-oss-20b | invalid | coverage 0.00 (answers start with its reasoning channel, not the answer token) | | | | |
| cloud (DeepSeek-Flash), reference | 0.868 | | 0.985 | 0.810 | 0.914 | |

## What this says

1. **Model choice is not the bottleneck in one-token mode.** Twelve current models from five families, 2B–14B,
   general, distilled-from-reasoning and pruned MoE: the best are within noise of the 4B. Bigger does not help
   (Qwen3.5-9B = 4B, as in BAKEOFF.md; Ministral-14B < 8B-class Qwen).
2. **Every local model is at chance on non-HTTP events** (0.41–0.59) where the cloud gets 0.81 from the same text.
   HTTP is near-solved locally (0.86–0.90 vs the cloud's 0.91). The whole local→cloud gap is non-HTTP, and no
   one-token model closes it.
3. **The difference that remains is reasoning.** The cloud thinks before answering; every local run here answers in
   one token with thinking disabled. The next test is a local model *allowed to reason* on non-HTTP events — and only
   on A4's uncertain band, where the cost is tolerable.
4. **Honourable mention:** Gemma-4-E4B — +0.014 at the same speed, best whole-day AUC of the locals (0.981). Not a
   win, but a free swap candidate if a second event agrees.

## Deviations

- Started on the laptop (10:39); moved to mac1 at 10:49 so the laptop could close (`a3b.py --via-load`: models
  swapped with qclassd's `/load` over the LAN). Gemma-4-26B REAP-14B was scored by the laptop run; everything
  else by mac1's. Same harness, same Macs.
- gpt-oss-20b's first attempt crashed the scorer on a no-answer response (fixed: no answer → 0.5 with coverage
  recorded); its re-run is invalid by the pre-registered coverage rule.

## Caveats

- One event, 199 labels (49 malicious): differences under ~0.05 cannot be resolved; a 12-way correction makes it
  harder. The prompt was tuned on Qwen (BAKEOFF.md threat 1), which favours the reference.
- Models run with defaults (each one's chat template, thinking off); no per-model prompt tuning.
