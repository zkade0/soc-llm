# A3d — does the context prompt replicate on the other five events? (2026-11-15)

Pre-registration: [A3d-PREREG.md](A3d-PREREG.md) (commit `3497f60`, before any A3d run). Raw output:
[A3d-RESULTS.txt](A3d-RESULTS.txt). Code: `a3d.py`. Qwen3.5-4B on all three Macs (run on mac1); no cloud calls.

## Result: not replicated — production keeps its question

| | quals | inv2 | inv3 | inv4 | inv6 | **pooled** |
|---|---|---|---|---|---|---|
| AUC vs cloud, production question (A) | 0.988 | 0.863 | 0.793 | 0.851 | 0.986 | **0.916** |
| + context paragraph (B) | 0.982 | 0.863 | 0.743 ✗ | 0.913 ✓ | 0.986 | **0.915** |
| non-HTTP, A → B | 0.833 → 0.782 | 0.841 → 0.819 | 0.913 → 0.911 | 0.885 → 0.862 | 0.818 → 0.839 | 0.874 → 0.859 |

**Primary: B − A = −0.000, p = 0.96; B higher in 2 of 5 events — not supported.** ✓/✗ = significant per event
(inv4 better, inv3 worse). Silver rules (prompt-independent): both near-perfect; B within 0.01 on 4 of 5 (inv3
−0.012) and flags fewer silver-benign signatures everywhere (0 % vs 1–2 %).

## What this says

1. **The non-HTTP gap is an inv5-hand-label phenomenon, not a general one.** On the other events the production 4B
   already agrees with the cloud on non-HTTP at 0.82–0.91. On inv5's hand-labelled hard set it was at chance (0.52).
2. **What the context fixes is specific:** that set was sampled across score bands and is rich in scoring-engine
   sweeps (40 of the original 89 "malicious" labels were the scoring engine). The paragraph tells the 4B exactly
   what the scoring engine looks like, so A3c's gain is real for that confusion — but the cloud-judged samples
   elsewhere contain few such cases, so on average nothing moves.
3. **Decision:** production's question is not changed. A3c's result stands for inv5's labels and is now framed as
   "fixes the scoring-engine confusion", not "closes the gap to the cloud".
4. **Measurement caveat for everything vs-cloud:** agreement with the cloud cannot separate "both right" from
   "both share framing"; only hand labels can, and they exist on one event. More hand labels (on a second event)
   would settle A3c/A3d properly.

## Caveats

- Labels are the cloud's calls, whose prompt has the same paragraph: if anything this favours B, and B still did not
  win. quals and inv6 samples are > 85 % cloud-positive (AUC near ceiling).
