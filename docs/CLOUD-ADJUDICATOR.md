# Cloud adjudicator: DeepSeek V4.1 Flash vs the local 4B

Written 2026-11-02. A small cloud reasoning model (`deepseek-v4.1-flash`, via OpenRouter / opencode-go) scored the
199 hand-labelled Inv5 events blind, as a candidate **silver-label source** for the unlabelled events (quals,
Inv2-4) and as a **reproducible, scripted** cloud data point (unlike the in-session Opus run in `cloud_compare.py`).
Scores are cached in `datasets/invitationals5/flash_preds.jsonl` (197/199; 2 hit an OpenRouter credit 402).
Reproduce: `./cloud_adjudicate.py` (collect) then `./cloud_analysis.py datasets/invitationals5 --corrected datasets/invitationals5/labels_corrected.json`.

## Result (vs the scoring-corrected labels, n=197, 49 malicious)

| model | AUC | precision | recall | FP | FN |
|---|---|---|---|---|---|
| local 4B (deployed) | 0.758 | 0.38 | 0.76 | 61 | 12 |
| **cloud Flash** | **0.868** | 0.49 | 0.80 | 40 | 10 |
| **avg(4B, Flash)** | 0.834 | **0.64** | 0.73 | **20** | 13 |
| max(4B, Flash) | 0.796 | 0.33 | 0.84 | 85 | 8 |
| hybrid (4B triage, Flash adjudicates 0.3–0.7) | 0.755 | — | — | — | — |

Against the **as-is** labels Flash scores only AUC 0.654 — but *only because it correctly calls all 40
scoring-engine sweeps benign*, which the mislabelled gold counts as errors. That is evidence the as-is labels are
wrong (see `docs/LABELING.md`), not that Flash is.

## What the cloud model does well

- **Gets scoring-vs-scanning right in both directions** — the crux of the whole FP problem. Scoring-engine
  host-sweeps → mean p=0.05 (40/40 benign); real red-team scanners (gobuster/sqlmap/nmap user-agents) → **mean
  p=0.98**. The local 4B also fires on scanners (0.96) but **cannot** clear the scoring engine; that is its gap.
- **Wins ~2:1 when the two models disagree.** They agree on 62% (122/197); on the 75 disagreements Flash matches
  the corrected gold **49 times vs the 4B's 26**. This is the strongest single argument for using Flash as the
  adjudicator / silver-labeller.
- **Decisive:** 66% of Flash's scores are <0.1 or >0.9, vs the 4B's 22% (which hedges mid-range).

## What it does poorly

- **Over-flags benign HTTP.** 31 of Flash's 40 false positives are HTTP (only 1 CONN). So its *benign* calls —
  especially on sweeps — are trustworthy, but its *malicious HTTP* calls are its noisy class. For silver labels,
  treat HTTP positives with more caution than CONN/scoring negatives.

## Recommendations

1. **Ensemble by simple averaging.** `avg(4B, Flash)` cuts false positives from 61/40 down to **20** and lifts
   precision to **0.64** — the 4B's hedging damps Flash's HTTP over-eagerness. Best operating point of the options.
2. **Skip the hybrid-band tier.** "4B triages, cloud adjudicates the 0.3–0.7 band" (AUC 0.755) *underperforms*
   plain averaging, because Flash is better *everywhere*, not just where the 4B is uncertain — confining it to the
   band wastes it. (Revisit only if cloud cost per call, not accuracy, is the binding constraint.)
3. **Flash is a sound silver-labeller** for the unlabelled events (2:1 disagreement win, correct on scoring and
   scanning), with the HTTP-positive caveat. Pair with `build_signatures.py` + stratified `cloud_adjudicate.py`.

## Model & context sweep (2026-11-02, via opencode-go, full 199)

Ran several adjudicators and the source-context enrichment on the same Inv5 set (`cloud_adjudicate.py --model …`
/ `--context`; analyse with `cloud_analysis.py --preds preds_<model>[-ctx].jsonl`). All vs the corrected labels:

| config | AUC | FP | note |
|---|---|---|---|
| **deepseek-v4.1-flash** (opencode-go) | **0.872** | 44 | best; matches OpenRouter flash (0.868) → endpoint doesn't matter |
| deepseek-v4.1-flash **+ source context** | 0.856 | 70 | **context HURT** — FP 44→70; the day-wide footprint pushed it toward over-flagging |
| glm-5.2 | 0.785 | 94 | clearly worse (double the FPs) |
| qwen3.8-max | — | — | timed out (>120s/call under 8-way concurrency; needs `--timeout`/fewer `--workers`) |
| deepseek-v4-pro | — | — | timed out likewise |

Takeaways: **plain deepseek-v4.1-flash is the adjudicator to use** — neither a different model nor the
source-context beat it, and the heavyweight reasoning models are too slow for bulk silver-labelling. The single
event's own text already carries the scoring-vs-scanning signal; adding the source footprint over-informs it.
(A per-destination DNS name↔IP context, aimed at external/C2 destinations, is still untried — see `TODO`.)

## Detection scope: what a pcap-only pipeline can and cannot see

Important honest boundary for the writeup. Zeek (+ Suricata) analysis of pcaps is **effective for
network-visible threats** — and this project demonstrably found them: scans (nmap/gobuster/sqlmap UAs), DNS
tunnels, C2 beacons, brute force, NTLM/AD attacks, protocol anomalies; the adjudicator reads Zeek-derived event
text and separates real scanners (p≈0.98) from the benign scoring engine (p≈0.05). The signal is in the data.

But a network-only pipeline is **structurally blind** to:
- **Encrypted payloads** — TLS hides C2 content (Zeek sees SNI/JA3/cert only); the HTTP-on-443 trick catches only
  *cleartext* misuse. HTTPS/DoH/domain-fronted C2 looks like ordinary traffic.
- **Host-level activity** — established reverse shells, in-memory/fileless malware, privilege escalation,
  living-off-the-land binaries that barely touch the wire. That is EDR/host-telemetry territory.
- **Legitimate-looking credential abuse** — valid RDP/SMB with stolen creds is near-indistinguishable at the
  packet level (a harder cousin of the scoring-vs-scanner problem).

Two caveats specific to this work: (1) WRCCDC is a *favourable* case — the red team runs loud, network-visible
tools; real-world APTs are quieter, so network-only detection degrades outside a CCDC. (2) The bottleneck so far
has been the **triage/labelling layer, not the sensors** — the data carried the signal; the local 4B was fooled
by the scoring engine (AUC 0.758), and a reasoning model lifted it to 0.872 on the *same* Zeek events. To close
the structural gap you add a host/EDR or auth-log signal alongside the network events — not a better pcap parser.

## TODO / revisit (refine the approach)

Deliberately left for a later refinement pass (see `[[soc-llm-refine-detection]]`):
- **DNS name↔IP context** for external/C2 destinations (needs `dns.log` A-records; built-in `--context` only does
  the source footprint so far, which hurt — a destination-domain signal is a different, untested idea).
- **Why context hurt**: inspect whether the footprint wording biased the model ("touched N teams" read as
  suspicious); try a terser/neutral phrasing before discarding context entirely.
- **Suricata ET Open** second sensor (not installed) — adds known-exploit signature coverage the behavioural
  Zeek scripts miss; re-ingest Inv5 for comparability if added.
- **Finish the model sweep** — retry qwen3.8-max / deepseek-v4-pro with `--timeout 300 --workers 3`.
- **Ensemble in production** — avg(4B, Flash) was the best operating point; wire it as the deployed scorer.
- **Host/EDR or auth-log fusion** — the real lever for the threats pcaps can't see.

## Caveats

- 197/199 for the original OpenRouter flash run (2 uncached from the credit 402); the opencode-go runs are full 199.
- Silver labels from a stronger model measure *agreement with Flash*, anchored by the Inv5 gold here — not
  independent ground truth. The multi-event story is "holds on Inv5 gold + N events' Flash-silver", which is
  stronger than one event but not a substitute for hand labels.
