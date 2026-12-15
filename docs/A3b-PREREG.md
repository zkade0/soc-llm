# A3b — pre-registration: every model that fits a 16 GB Mac vs Qwen3.5-4B (written 2026-11-15, before any A3b run)

Follows A3 (Foundation-Sec lost, 0.645 vs 0.761). Post-hoc A3 reading: both local models are at chance on non-HTTP
events where the cloud gets 0.81 from the same text, so a more capable local model may close the gap. Kaden asked
to try every candidate that fits, using all three Macs.

**Candidates** (mlx-community 4-bit unless noted; weights must fit the Macs' 12.7 GB GPU working set):
gpt-oss-20b (MXFP4, 11.2 GB, borderline), Gemma-4-26B-A4B REAP-14B (11.2 GB, borderline), Ministral-3-14B-Instruct,
Gemma-3-12B, MiMo-V2.6-Distill-Qwen-9B, Gemma-4-E4B (QAT), Gemma-4-12B, Qwen3.5-9B, DeepSeek-V4-Pro-Qwen3.5-9B
(distill), Ministral-3-8B-Instruct, Qwen3.5-4B 8-bit, Qwen3-4B-Instruct-2507, Nemotron-3-Nano-4B. Exact repos in
`a3b.py`. Excluded as too large: Qwen3.6-27B (16.1 GB), Gemma-4-26B-A4B QAT (15.6), Qwen3.6-35B-A3B REAP-19B (13.2).
Not repeated: models that already lost in BAKEOFF.md (Llama-3.1-8B, Gemma-3-4B, Granite-4.0-H-Tiny) and A3
(Foundation-Sec).

**Harness.** Identical to A3 (`a3.score`): 199 inv5 hand labels, production question and system line, menus D and
AB, each model's own chat template with thinking disabled (`qclassd.py`). Coverage < 0.8 on both menus → invalid
(e.g. a model whose first token is not the answer). A model that cannot load or serve on mlx-lm 0.32 → "did not
run", reported. Reference = A3's Qwen3.5-4B run (best menu AB, 0.761).

**Primary.** Each challenger's better valid menu vs the reference, paired DeLong, **Holm-adjusted over the
challengers that ran**. A challenger "beats" Qwen3.5-4B if its AUC is higher with Holm p < 0.05 and it takes no more
than 3× the reference's time per signature. If several do, the highest AUC is the candidate — and because it was
picked from many on these 199 labels, it must be confirmed on another event before it replaces production.

**Secondary (descriptive).** Whole-day AUC; HTTP / non-HTTP AUC (the gap A3 found); speed.

**Caveats known up front.** 199 labels: a 13-way Holm needs a big effect. Prompt tuned on Qwen. One event.
