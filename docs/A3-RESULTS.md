# A3 — security-tuned model bake-off on the hand labels (2026-11-15)

Pre-registration: [A3-PREREG.md](A3-PREREG.md) (commit `1b6c668`, before any A3 run). Raw output:
[A3-RESULTS.txt](A3-RESULTS.txt). Code: `a3.py` (`--score`, `--eval`). Qwen served on mac2, Foundation-Sec on mac3
(`qclassd.py`, over Wi-Fi); no cloud calls.

## Result: Qwen3.5-4B stays

| scorer (inv5, 199 labels, 49 malicious) | sample AUC | whole-day AUC | s / signature (3 asks) |
|---|---|---|---|
| **Qwen3.5-4B, AB** (best menu) | **0.761** [0.676–0.837] | 0.974 | 1.03 |
| Qwen3.5-4B, D (production menu) | 0.754 [0.668–0.830] | 0.974 | 1.03 |
| Foundation-Sec-8B, D (best menu) | 0.645 [0.562–0.721] | 0.877 | 1.34 |
| Foundation-Sec-8B, AB | 0.640 [0.560–0.718] | 0.872 | 1.34 |
| cloud (DeepSeek-Flash), for reference | 0.868 [0.794–0.931] | 0.985 | — |

**Primary:** Foundation-Sec − Qwen = **−0.115, DeLong p = 0.001** — the security-tuned 8B is significantly *worse*,
and slower. Qwen stays the first tier.

Sanity: Qwen's re-scored D menu matches the stored production scores (mean |difference| 0.009, AUC 0.754 vs 0.758,
p = 0.46), so the serving setup is unchanged. The answer menu makes no difference for either model (p = 0.57 / 0.64).

## What this says

1. **Security pre-training does not buy judgment on the hard cases.** BAKEOFF.md's silver labels (attack-tool
   strings, OS updates) are easy for every model; on the hand-labelled hard set Foundation-Sec falls well behind.
2. **Post hoc (not tested): the loss is mixing, not HTTP.** On HTTP events alone Foundation-Sec is level with Qwen or
   slightly better (AUC 0.890 vs 0.865); it scores HTTP low across the board (malicious HTTP mean 0.41, benign 0.12)
   and non-HTTP higher, so pooled ranks interleave badly. It flags 13 of 49 malicious at 0.5 (Qwen 35).
3. **Post hoc, and the bigger finding: on non-HTTP events both local models are at chance** (AUC 0.52 / 0.45; 100
   labels, 19 malicious — logins, DNS, beacons, scoring-engine sweeps), while **the cloud reaches 0.81 on the same
   text** (HTTP: 0.91). The evidence *is* in the event text; the small models cannot read it. The cloud's whole lead
   over the 4B sits mostly in these events — so a stronger (or reasoning) local model is still worth testing there,
   and a better model is not ruled out by this result, only Foundation-Sec is.

## Caveats

- One event, 199 labels. The prompt was tuned on Qwen (BAKEOFF.md threat 1); the AB menu only removes answer-token
  bias. Foundation-Sec is a local 4-bit conversion with default settings (as in BAKEOFF.md).
- The per-type breakdown was looked at after the primary; it suggests hypotheses, it does not test them.
