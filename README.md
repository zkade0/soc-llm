# SOC-LLM: local vs. cloud LLMs for security triage on real red-team traffic

Code, pre-registrations, results and derived data for the paper

> **Cloud-Based versus Locally-Hosted Large Language Models for Security Triage: A Comparative Evaluation on Real
> Red-Team Network Traffic** — Kaden Zobel, Southern Utah University (advisor: Glen Sagers), December 2026.
> The paper is in [`paper/SOC-LLM-final-paper.docx`](paper/SOC-LLM-final-paper.docx).

Can a small open-weight LLM on one Apple Silicon Mac mini triage security events as well as a cloud reasoning model,
at what latency and cost, and in which operating mode? The study uses the public packet captures of the 2026 Western
Regional Collegiate Cyber Defense Competition (WRCCDC, [archive.wrccdc.org](https://archive.wrccdc.org)): six
competition days, 5.46 TB of real red-team-versus-student traffic.

## Headline results

| Question | Result |
|---|---|
| **RQ1 accuracy** | Local Qwen3.5-4B (4-bit) agrees with the cloud model (DeepSeek-Flash) at AUC 0.79–0.99 across days; on 199 hand-labeled events 0.758 vs the cloud's 0.868 (p = 0.002), the gap almost all in non-web events. None of 13 local models that fit 16 GB beat it; verified host facts and a 5 % cloud budget close most of the gap. |
| **RQ2 quantization** | 4-, 8- and 16-bit weights × full / 8 / 4-bit KV cache: AUC within 0.01 (pre-registered non-inferiority met). With chunked prefill a 16 GB Mac reads 135k-token windows; a 4-bit KV cache cuts that memory by 28 %. |
| **RQ3 cost** | A local verdict takes 0.11–0.26 s; a competition day costs ~$0.12 of electricity vs $15–39 of cloud calls, plus ~$1,300 per Mac. |
| **RQ4 real time** | Replayed load test, 5 s budget: one Mac keeps up to 50 events/s (2.8 new signatures/s); the cloud also reaches 50 events/s but with less margin (2.5–3.6 s per reasoning call). |

The hardest problem was the labels: 40 of the 89 events first labeled malicious were the competition's scoring engine.

## Layout

| Path | What |
|---|---|
| `soc_pcap.py` | The pipeline on any pcap: Zeek → 60-second events → signatures → local verdicts ([docs/G2-TOOLKIT.md](docs/G2-TOOLKIT.md)) |
| `events_lib.py`, `build_events.py`, `build_signatures.py`, `ingest.zeek`, `deep/` | Event builder and Zeek scripts (request bodies, inventory, files, TCP/IP + JA4 fingerprints, ARP) |
| `qclassd.py`, `classify.py` | The one-token debiased classifier server (MLX) and client |
| `cloud_adjudicate.py` | Cloud reference model calls (OpenAI-compatible; key from `OPENROUTER_API_KEY`) |
| `rq2.py`, `rq4.py`, `paper/rq1_prf.py` | RQ2 quantization grid, RQ4 load test, RQ1 precision/recall/F1 |
| `r1.py` … `r5.py`, `a3*.py`, `a5.py`, `a6*.py`, `cascade.py`, `calibrate.py`, `w1_run.py`, `w2.py`, `s*.py`, `host_os.py`, `ad_*.py`, `beacon.py`, `plant.py` | The v8 experiments (planted attacks, baselines, bake-off, verified facts, cascade, calibration, weak supervision, host typing, AD detection) |
| `stats_ci.py` | Bootstrap CIs and paired DeLong tests |
| `docs/*-PREREG.md`, `docs/*-RESULTS.*` | Every pre-registration (written before the run) and its results |
| `docs/PIPELINE.md`, `docs/LABELING.md`, `docs/COST.md`, `docs/V8-PLAN.md`, `docs/PROPOSAL-VS-DELIVERED.md` | Method, labeling, cost model, experiment plan with deviations log, proposal reconciliation |
| `datasets/invitationals5/` | inv5 hand labels (`labels.csv`, `labels_corrected.json`) and saved cloud/model predictions |
| `multiview/` | Self-hosted dashboard + derived per-day data (netmaps, flow profiles, verdicts, cloud predictions) |
| `paper/` | Paper source (`build_paper.js`, docx-js), figures (`figures.py`) and the built `.docx` |

## Reproducing

- **Offline results** (no model or cloud calls): `scripts/reproduce.sh` re-derives 18 results from saved scores and
  compares them with `docs/*-RESULTS.txt`. It needs the per-event working data (`datasets/<event>/`: conn logs,
  events, verdicts, flow profiles, ~16 GB), which is not in this repository; it is available from the author on request.
- **From raw traffic:** download captures from archive.wrccdc.org, then `python3 soc_pcap.py <pcap-or-dir>` (Zeek 8
  with the scripts here; the local model needs an Apple Silicon Mac with `mlx-lm`).
- **RQ2 / RQ4:** start `qclassd.py` on a Mac (see its docstring), then `rq2.py --run <url>` / `rq4.py --local <url>`;
  `rq4.py --cloud --provider openrouter` for the cloud arm. `--eval` writes the results files.
- Run notes in some docs refer to the original three-Mac setup (`mac1.local` … `mac3.local`); substitute your own hosts.

## Data

The packet captures are WRCCDC's public archive. This repository contains only derived data (events, signatures,
model verdicts, labels). Competition traffic includes credentials that teams and the red team typed into services
during the event; they appear in derived HTTP signatures as captured.

## AI-use disclosure

Anthropic's Claude was used as a coding and writing assistant: to write and debug analysis code and to draft and edit
text. The research questions, design and conclusions are the author's, and every reported number comes from code and
data the author reviewed.

## License

Code: MIT (see `LICENSE`). Derived data: provided for research and education; the underlying captures are WRCCDC's.
