# LABEL2 — a second hand-labelled event, inv4 (written 2026-11-15, before any inv4 label exists)

Why: every v8 result on the 4B's judgment rests on inv5's 199 hand labels; elsewhere only agreement with the cloud
can be measured, which cannot separate "both right" from "both share a framing" (A3d). A3c (context prompt +0.070
on inv5) did not replicate against the cloud on five events. A second hand-labelled event settles it.

**Sample** (`label_build.py build`, seed 1): inv4, 200 signatures, 20 per (HTTP or not) × 4B-score band
[0, .3, .5, .7, .9, 1], i.e. label.py's inv5 design with the 4B verdict instead of p_context (not available outside
inv5). Weights = stratum size / sampled, for whole-day numbers. The labeller (Kaden) sees the event text and
prompt-free host facts (flow profile, attack-tool UAs, alerts), never a model score; docs/LABELING.md's
scoring-engine rule applies. Unsure = skipped.

**Primary (A3c replication on hand labels).** Qwen3.5-4B one-token (qclassd, menu D): production question (A) vs
the context question (B, `a3c.Q_CTX`), sample AUC on the inv4 labels, paired DeLong. Replicates if B > A with
p < 0.05. If it does, production's question changes (A3d's pre-registered consequence); if not, A3c stays an
inv5-only finding.

**Secondary.** Non-HTTP AUC; whole-day AUC; the stored production verdict (verdicts_4b) vs the re-score (sanity);
A3b's top two (Gemma-4-12B, DeepSeek-V4-Pro-Qwen3.5-9B) and Gemma-4-E4B vs the 4B, one-token, both questions
(descriptive). Cloud verdicts on the 200 are optional (200 calls, run by Kaden via `!`); if run, cloud AUC is
reported too.

**Seen before writing this.** Stratum sizes only. No label, and no score of the 200 sampled signatures, has been
looked at; scores are computed only after the labels are imported.

## Amendment (2026-11-16, before any label exists): cues and confidence

Kaden is not a security analyst, so the page now (a) shows **fact-based cues** per row — regexes on the event text
(attack-tool UA, Zeek notice, nmap, exploit-looking URL, executable; OS-update UA, big-vendor domain, mDNS) and
flow-profile facts (scoring-engine pattern, failure-dominated, many ports, alert count), never a model score — and a
short guide per event type; and (b) asks for a **confidence 1–10** with each label.

Consequences fixed now: **the primary uses labels with confidence >= 6**; the same comparison is reported for all
labels and for confidence >= 8. Labels lean on the same facts as the rule-based voters (R2), so these labels measure
the models against careful, rule-informed judgment — not against an independent expert. Rows the labeller cannot
place are skipped, so the labelled set will under-represent the hardest cases; the skip count per stratum is reported.

**Amendment 2 (2026-11-16, Kaden's suggestion, before any label was imported):** public destination IPs now show
their owner (ASN + organisation, offline lookup in iptoasn.com's `ip2asn-v4.tsv.gz`, downloaded 2026-11-16 to
`datasets/reference/`; IP ownership a year after the traffic, stable for big providers), and a cue compares the
event's server name (TLS SNI / HTTP host) with that owner: agree → leans benign; big CDN → can't confirm; brand
mismatch → look closer. "Owned by Google" rules out a spoofed name, not misuse of a cloud provider.
