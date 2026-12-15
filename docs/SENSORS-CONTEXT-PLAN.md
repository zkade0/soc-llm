# Pre-registered: more sensor signal (v3) and day-level context for the model (v4)

Status: **written before either run** (2026-09-28, B60 box). Append deviations at the bottom with a timestamp.

## What changes

| run | sensors | model input | prompt | cache variant |
|---|---|---|---|---|
| b60-v1 (done, baseline) | Zeek 9.0.0 + ingest.zeek (2026-09-23) | event text | D-fs (few-shot, 1/0) | `verdicts/qwen3.5-4b/D-fs` |
| **v3** | Zeek 9.0.0 + JA4+/HASSH packages + community-id, known-services, software, HTTP POST bodies (512 B); **Suricata 8.0.7 + ET Open** (53,018 enabled rules, 2026-09-28, checksum rules removed, HOME_NET = 10.100.0.0/16 + 192.168.50.0/24, EXTERNAL_NET = any) | event text (+ body, bytes/duration, JA4, HASSH, ALERT events) | D-fs | `D-fs` under the v3 run dir |
| **v4** | same as v3 | v3 text **+ day context line** (context.py: scanner, attack-category Suricata alerts as src/dst, beacons, beacon targets, long sessions); coarse context tags in the signature | D-fs | `D-fs-ctx` |

Model and engine fixed for both: Qwen3.5-4B bf16 on vLLM (B60), few-shot examples `fewshot-inv5.json` unchanged
(they carry no context line; recorded as a limitation).

## Hypotheses

- H3 (v3 vs b60-v1): the new sensor signal surfaces attack activity the baseline could not see, specifically
  POST-body injection, response-side exploitation evidence (ATTACK_RESPONSE) and C2 over HTTP on 443.
- H4 (v4 vs v3): day context raises scores of context-dependent attacker events (logins/sessions from hosts that
  scanned or attacked, beacon traffic) **without** raising benign false-positive proxies.

## Measures (all computed per signature and per event where stated)

1. **Silver rules** (bakeoff.py POS/NEG regexes, applied to the new example texts): macro-AUC over the 5 rule groups,
   v3 vs v4 (and b60-v1 for reference). Content-based labels, independent of context.
2. **Benign false-positive proxies** (share of signatures >= 0.5): OS update, big-vendor DNS/TLS, mDNS, ad-tech domains
   (regex `adform|adnxs|doubleclick|dotomi|mfadsrvr|pubmatic|rubicon|criteo|taboola|outbrain|admaster|adsystem`).
3. **Watch list** (mean p): SSH login from 10.198.226.77; beacon to 10.193.202.204; team box -> pastebin.com;
   exe pushed by 10.234.234.234; WordPress ip-api.com lookups (expected benign); plus new: HTTP POST to
   10.213.37.x:443 (suspected C2), events from web servers that sent /etc/passwd (ATTACK_RESPONSE).
4. **Detector coverage (v3 only is independent):** share of events that have an attack-category Suricata alert for
   the same (src, dst, 60 s window) and are scored >= 0.5. For v4 this is **circular** (the context contains those
   alerts) and is reported but not used as evidence.
5. **What the LLM adds:** events scored >= 0.9 with no Suricata alert and no Zeek notice for the same (src, dst, window),
   grouped as in findings.md; reviewed by hand (top 50).
6. Cost: signatures, LLM minutes, wall clock (TIMING.md).

## Decision

- v3 is kept if it adds at least one of the H3 classes to findings.md top groups without raising any FP proxy by
  more than 5 percentage points.
- v4 is kept if silver macro-AUC does not drop by more than 0.005 vs v3, no FP proxy rises by more than 5 points,
  and the SSH-login and beacon watch items both rise to >= 0.5. Otherwise context stays off by default.

## Known limitations

- Whole-day context is retrospective (uses events after the one being judged); fine for a day dataset, not for live.sh.
- Few-shot examples have no context line, so the model sees the context format only in the query.
- No human labels; the watch list is partly derived from earlier model output.

## Results (2026-09-28, eval_run.py, B60 box)

| measure | b60-v1 | **v3** | v4 |
|---|---|---|---|
| signatures | 70,691 | 72,907 | 84,221 |
| silver macro-AUC | 0.9992 | **0.9990** | 0.9397 |
| FP OS update / vendor DNS-TLS / mDNS / ad-tech (share >= 0.5) | 0.0% / 5.6% / 60.9% / 29.8% | **0.1% / 3.5% / 60.9% / 24.4%** | 61.3% / 96.9% / 99.3% / 100% |
| watch: SSH login from 10.198.226.77 | 0.03 | 0.03 | 0.98 |
| watch: beacon to 10.193.202.204 | 0.78 | 0.76 | 1.00 |
| watch: C2 POST to 10.213.37.x:443 | not visible | **0.98** | 1.00 |
| watch: ATTACK_RESPONSE (/etc/passwd leaving servers) | not visible | **1.00** | 1.00 |
| detector coverage (>= 0.5) | 0.96 (n=10,081) | **0.92 (n=219,141)** | 1.00 (circular) |
| LLM-only events >= 0.9 | 261,368 | 182,834 | 2,005,924 |
| wall clock | 2h03m (with detours) | **1h16m** (ingest incl. Suricata 74 min) | + ~80 min LLM |

**Decision.** v3 is **kept**: it adds H3 classes to the top of findings.md (Zerologon CVE-2020-1472 against 6 hosts,
GODSpy webshell, xp_cmdshell, shell execution in URIs, PHP system command in POST bodies, RFI, WinRM lateral movement on
17 hosts, /etc/shadow in URIs) and no FP proxy rises by more than 5 points. v4 **fails** (macro-AUC -0.059, every FP
proxy up by 38-94 points); context stays off by default. H4 rejected in this form.

**Why v4 failed.** The context tags describe the host, not the event. context.py tagged 3,119 of 4,185 hosts as scanners
(the rotating scoring-engine and red-team sources sweep 20+ hosts a minute) and 3,307 with attack alerts; every team
server was a Suricata target at some point, so nearly every event carried "dst was the target of ...", and the 136
beaconing hosts carried "src beacons to ..." on their Windows Update and DNS traffic too. The model read the context as
a verdict. See V5-PLAN.md for the redesign.

**Incident.** At 14:17:59 the B60's compute engine hung and was reset by the xe driver (`Engine reset: engine_class=ccs`),
vLLM died with `UR_RESULT_ERROR_DEVICE_LOST` after ~2.5 h of continuous load, and 1,671 v4 signatures were left
unclassified; the container had no restart policy. Finished after a restart (resumable cache), no verdicts lost.

## Deviations

- v4 needed a second day_classify pass for 1,671 signatures after the GPU reset (same code and settings).
