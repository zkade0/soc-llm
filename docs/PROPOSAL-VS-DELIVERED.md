# Proposal vs. Delivered — a reconciliation
Kaden Zobel · SOC-LLM · Southern Utah University · 2026-11-17

**One line.** The project kept the proposal's central question — *should a SOC run LLM triage in the cloud or
locally?* — and its hardware bet (consumer Apple Silicon, local = data stays home, no recurring bill). It replaced
nearly every concrete method, because swapping synthetic benchmarks for one real competition corpus exposed problems
the proposal did not anticipate, and the work turned to meet them.

## Research questions
| RQ | Proposed | Delivered | Status |
|---|---|---|---|
| **RQ1** cloud vs. local accuracy | frontier cloud (GPT-4o / Claude / Gemini) vs. 7–8B local, P/R/F1/FPR | A 4-bit **Qwen3.5-4B** vs. a cloud reasoning reference (**DeepSeek-Flash**) across six events; a **13-model local bake-off** (foundation-sec-8b, gemma, ministral, gpt-oss, …) — none beat the 4B. AUC-vs-cloud 0.79–0.99; on inv5's corrected hand labels 0.75 (4B) vs. 0.87 (cloud). | **Addressed, reframed** |
| **RQ2** weight + KV-cache quantization sweep | Q4/Q8/FP16 × KV-cache FP16/Q8/Q4, long-context memory limits | Not run. One 4-bit model; no systematic quantization or KV-cache study. | **Not delivered** |
| **RQ3** latency, throughput, cost/event | tokens/s, latency, cost-per-log-line | **Delivered:** ~260 ms/verdict, ~2.5 verdicts/s per Mac, Zeek ~280 Mbps; cost model (`docs/COST.md`): local ≈ $0.12–0.46 of power per event-day vs. ~$15–59 full-cloud; honest hardware amortization (~$3,900 one-time). | **Delivered** |
| **RQ4** streaming vs. batch, events/s viability | <5 s/event streaming; 24-h batch top-N; drop-rate curve | **Partial:** real-time "as the day unfolds" replay and batch top-N both shown; throughput measured. No formal drop-rate / events-per-second viability curve. | **Partial** |

## Methodology deltas
| Dimension | Proposed | Delivered | Why |
|---|---|---|---|
| **Data** | HDFS, BGL, CICIDS2017, EVTX-ATTACK-SAMPLES | **WRCCDC 2026 PCAPs** — 6 events, 5.46 TB, real red-team vs. student-team traffic | Chose one real, recent, public corpus with known attackers over synthetic/standard benchmarks. None of the proposed datasets are in the repo. |
| **Log sources** | 4 (PCAP, Windows Event Log, Linux syslog/audit, distributed logs) | **1: network PCAP → Zeek.** Windows (DCSync/ZeroLogon) and Linux (reverse shells) findings are *derived from network capture*, not host event logs. | WRCCDC publishes packet captures, not host logs; the multi-source plan was not feasible from this corpus. |
| **Local models** | Llama 3.1 8B, Qwen 2.5 7B, Mistral 7B via **llama.cpp** | **Qwen3.5-4B 4-bit via MLX** as the workhorse; 13 models benchmarked | Apple-Silicon-native MLX; a debiased one-token method made a 4B competitive, so the ceiling question shifted to "how small can win." |
| **Cloud models** | GPT-4o, Claude 3.5, Gemini 2.5 | **DeepSeek-Flash** (reasoning) reference; GLM-5.2 compared | A reasoning model on an existing subscription; used as a stand-in answer key, not ground truth. |
| **Hardware** | single M2 Pro (16 GB) | **3× M2 Pro** minis (argued: one suffices for real-time; three clear a season faster) | Throughput for a 5.46 TB season; the single-node *viability* claim is preserved in the analysis. |

## Scope delivered beyond the proposal
Most of the project's actual contribution is work the proposal did not scope:
- **Behavior-over-signatures triage** — profiling each host over the whole window instead of judging lone alerts (70k alerts → ~200 that matter).
- **Label-free learning** — cloud→local distillation, weak-supervision label model, unsupervised baselines.
- **Evaluation with ground truth by construction** — planted-attack harness (scans, floods, beacons, exfil) with known answers and bootstrap CIs, because the hand labels proved unreliable (40 of 89 "malicious" were the benign scoring engine).
- **Verified-facts injection** — feeding the small model checked facts (IP owner, direction, host type, deep-packet facts) lifts it 0.75 → 0.82, and 0.48 → 0.72 on non-web events.
- **Protocol & deep-packet forensics** — AD-attack, pivot and host-type detectors; JA4 fingerprints, YARA, TCP/IP OS fingerprinting; recovered C2 binaries and plaintext reverse-shell transcripts.
- **Generalization** — a one-command tool (`soc_pcap.py`) run on malware, medical-IoT and enterprise captures; cross-year WRCCDC 2024/2025; a reproducible benchmark (`scripts/reproduce.sh`).

## Anticipated committee questions
- **"RQ2 (quantization) and four log types were central to the proposal — where are they?"** Honest answer: RQ2 was dropped when the project pivoted to real PCAP data and the deeper detection problems it surfaced; the four-source plan collapsed to network capture because WRCCDC provides packets, not host logs. Both are scope reductions, stated plainly, not quiet omissions.
- **"Is 'AUC vs. the cloud' real accuracy?"** No — it is agreement with a stronger model. Only one day has hand labels (and those were ~45% wrong on the positive class), which is exactly why the planted-attack evaluation and label-free framing exist.
- **"Why a 4B, not the proposed 7–8B?"** A debiased one-token method made a 4B match larger models in a 13-model bake-off; the sharper question became how small a model can still triage, and what *verified facts* (not more parameters) buy.

**Framing for the defense:** replacing synthetic benchmarks with one real, messy, recent corpus forced the project
to confront unreliable labels, the scoring-engine confound, and signatures that don't generalize — which is why the
work evolved from a quantization/accuracy bake-off into a study of *behavior-first, label-free, local* triage. The
thesis the proposal set out to test (local can do a frontier model's job, offline, for pennies) is answered; the road
there changed.
