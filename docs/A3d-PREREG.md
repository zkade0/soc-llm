# A3d — pre-registration: does the context prompt replicate on the other five events? (written 2026-11-15, before any A3d run)

A3c (inv5, secondary comparison): adding the cloud's domain-context paragraph to the 4B's one-token question lifted
AUC 0.761 → 0.831, non-HTTP 0.518 → 0.802. Before changing production's question, replicate on quals, inv2, inv3,
inv4, inv6 (no hand labels there).

**Arms.** Qwen3.5-4B (qclassd, menu D = production): **A** production question; **B** the context paragraph +
production question (`a3c.Q_CTX`). Both re-scored now on the same Macs, same texts (signatures.csv `example`).

**Labels.** (1) The cloud's call (DeepSeek-Flash p >= 0.5) on its existing ~500-signature sample per event
(flash_preds.jsonl; 2,496 total). **Circularity caveat:** the cloud's prompt contains the same paragraph, so higher
agreement can partly be shared framing — which is why (2) exists. (2) Prompt-independent silver rules (bakeoff.py's
event-agnostic POS: attack-tool UA, Zeek detections, nmap probes; NEG: OS updates, big-vendor DNS/TLS, mDNS),
≤ 100 per rule per event, seeded.

**Primary.** Pooled over all five events' cloud-judged signatures: AUC vs the cloud's call, B − A, paired DeLong.
Supported if B is higher with p < 0.05 **and** B is higher in at least 4 of the 5 events.

**Secondary.** Same on non-HTTP signatures only (pooled and per event). Silver rules per event: B must not lose more
than 0.01 AUC vs A (non-inferiority on easy cases) and the share of silver-benign signatures flagged at 0.5 is
reported for both.

**Seen before writing this.** Set sizes and label balance only (quals is 473/498 cloud-positive; non-HTTP counts
51–175 per event). No A3d score has been computed.

**If supported:** production's default question becomes the context question (`day_classify.py --question`),
logged here, and A1's calibrator is refit (the score distribution changes).
