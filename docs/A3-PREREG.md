# A3 — pre-registration: security-tuned model bake-off on the hand labels (written 2026-11-15, before any A3 run)

V8-PLAN.md A3: "one clean head-to-head [foundation-sec-8b] vs Qwen3.5-4B on the inv5 labels, one-token method, same
prompt. *Criteria:* keep whichever wins AUC at equal latency; document the delta either way."

**Why now.** A4 found the 4B's remaining errors are confident ones that uncertainty routing cannot find; a better
first tier is the other way to close the 4B→cloud gap (0.758 vs 0.868 sample AUC). The September bake-off
(BAKEOFF.md) compared models only on silver labels (rule-matched easy rows, AUC ~0.99 for everyone) — not on the
hard, hand-labelled cases.

**Models.** `mlx-community/Qwen3.5-4B-4bit` (reference, production) vs Foundation-Sec-8B-Instruct 4-bit (the
local conversion used in BAKEOFF.md, `~/models/foundation-sec-8b-instruct-4bit` on mac1). Both served by
`qclassd.py` on the Macs (Wi-Fi LAN), one model per Mac.

**Eval set.** The 199 inv5 hand labels (corrected, 49 malicious; `r5.load_hand`), event text = signatures.csv
`example`, exactly what production classified.

**Prompt.** Production system line and question. Two answer menus per model, both run for both: **D** (production
"1/0") and **AB** (malicious/benign options in both orders, averaged — removes answer-token bias, which BAKEOFF.md
found skews Foundation-Sec toward "0"). A run with mean coverage < 0.8 is invalid. Each model is represented by its
better valid menu (the same optimistic selection for both).

**Primary.** Foundation-Sec best − Qwen best, sample AUC, paired DeLong. **Foundation-Sec is adopted only if** its
AUC is higher with p < 0.05 **and** it is no slower than 1/3 of Qwen's speed (same Macs, same three asks per
signature); otherwise Qwen stays. The delta is reported either way.

**Secondary.** Whole-day AUC (band-reweighted, as R5/A4); each model's best vs the cloud (DeLong); D vs AB within
each model; Qwen D re-scored vs the stored production score (sanity: should match closely — differences mean the
serving setup changed).

**Seen before writing this.** The labels, the production 4B scores and the cloud verdicts on these 199 (R5/A1/A4).
No Foundation-Sec verdict on these signatures exists (its bake-off runs were on the silver + hard sets of an older
dataset version; the hand-labelled signatures were not checked against them and are not used).

**Caveats known up front.** 199 labels (49 malicious): only large differences reach p < 0.05. The prompt was tuned
on Qwen (BAKEOFF.md threat 1); AB only partly compensates. One event.
