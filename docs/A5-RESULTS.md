# A5 — verified facts as model input (2026-11-16)

Pre-registration: [A5-PREREG.md](A5-PREREG.md) (commit `66ddf76`, amendments `f8ec668` direction, `6a10fce` host type —
all before any A5 result). Raw output: [A5-RESULTS.txt](A5-RESULTS.txt). Code: `a5.py`. Qwen3.5-4B one-token on the
three Macs; no cloud calls.

## Result: primary narrowly not supported; facts help, most where the 4B was weakest

| input (inv5, 199 hand labels) | AUC | non-HTTP | HTTP | whole-day |
|---|---|---|---|---|
| A plain (production) | 0.754 | 0.483 | 0.871 | 0.974 |
| **F + verified facts** (primary) | **0.799** | 0.618 | **0.911** | 0.983 |
| FC + facts + context paragraph | **0.843** | **0.801** | 0.876 | 0.980 |
| FD + facts + direction | 0.790 | 0.610 | 0.895 | 0.981 |
| FH + facts + direction + host type | 0.787 | 0.618 | 0.882 | 0.979 |
| cloud, for reference (no facts) | 0.868 | 0.810 | 0.914 | 0.985 |

- **Primary F − A: +0.046, p = 0.098 — not supported** at the pre-registered bar. On non-HTTP, where the 4B was at
  chance, F − A is significant (0.483 → 0.618, p = 0.002); on HTTP the facts bring the 4B level with the cloud.
- FC − A: +0.089, p = 0.011 — the best local result so far, within reach of the cloud.
- Direction (FD − F −0.010) and host type (FH − FD −0.003) add nothing on top: the locations already carry it.
- **Five events, agreement with the cloud's call (the cloud never saw the facts, so no shared framing):** F − A
  pooled **+0.024, p < 0.0001**; inv3 0.793 → 0.951. FC *lowers* agreement on inv2 / inv4 (0.863 → 0.777, 0.851 →
  0.771) — the context paragraph pushes the 4B away from the cloud there.

## What this says

1. **Verified facts are the most consistent improvement found for the local model**: better on inv5's hand labels
   (n.s. overall, significant on non-HTTP), and closer to the cloud on every event but inv2 — without the circularity
   that sank A3d.
2. **Facts + context is strongest on inv5 but not portable**: it moves away from the cloud elsewhere, consistent with
   A3d (the paragraph fixes inv5's scoring-engine confusion).
3. **Recommended next production change (to confirm):** add the facts line (F) to the 4B's input. It needs the
   per-event flow profiles and content flags, which the pipeline already computes.

## Caveats

- One hand-labelled event. inv5's label correction used the same profile facts (teams, established share), so F
  partly gives the model the rule's inputs — a fair deployment question, but stated.
