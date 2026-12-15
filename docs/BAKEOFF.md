# Model bake-off (2026-09-23)

Question: does another locally runnable model classify WRCCDC events better than `mlx-community/Qwen3.5-4B-4bit` under
the production prompt? Code: `bakeoff.py` (commits `1ffb37b`, `97d0491`), `bakeoff_queue.sh` (`9e9250f`, `97d0491`).
Raw per-run scores: `~/wrccdc/bakeoff/<run>.jsonl` on mac1 (first line `_meta`: name, n, seconds, per_s; then
`{"sig","p","cov"}` per signature). Report output of the plain runs: `datasets/invitationals5/bakeoff-report.txt`.
No human labels exist, so everything below is measured against rule-based ("silver") labels; see Threats to validity.

## Evaluation set

Built by `eval_set()` from `~/wrccdc/invitationals5/dataset/signatures.csv` (the v2 dataset, 70,691 signatures),
`random.Random(1)`, identical for every run. Text sent to the model = the signature's `example` column.

Silver labels (regex over `example`; each rule sampled to at most `CAP = 300` matches):

| label | rule | regex | rows |
|---|---|---|---|
| 1 | attack tool UA | `user_agent=(gobuster\|sqlmap\|WPScan\|Mozilla/5\.0 \(compatible; Nmap\|Nikto\|hydra)` | 300 |
| 1 | zeek detection | `note=(HTTP::SQL_Injection_Attacker\|SSH::Password_Guessing)` | 2 |
| 1 | nmap probe | `query=nmap\|client=SSH-\d\.\d+-Nmap\|cookie=nmap` | 6 |
| 1 | beacon to 10.193.202.204 | `-> 10\.193\.202\.204:80 expected=HTTP` | 1 |
| 1 | exe from 10.234.234.234 | `^FILE 10\.234\.234\.234 .*x-dosexec` | 1 |
| 0 | OS update | `user_agent=(Debian APT-HTTP\|Windows-Update-Agent\|Microsoft BITS\|Microsoft-Delivery-Optimization)` | 300 |
| 0 | big-vendor DNS/TLS | `(query\|server_name)=\S*\b(microsoft\|windowsupdate\|ubuntu\|debian\|mozilla\|google\|gstatic\|apple\|office\|live\|bing\|msftconnecttest\|digicert\|github\|cloudflare)\.(com\|org\|net\|io)\b` | 108 |
| 0 | mDNS/LLMNR | `-> (224\.0\.0\.251\|ff02::fb\|ff02::1:3)` | 64 |

Total 782 silver rows (310 label 1, 472 label 0). If a signature matched two rules it would be stored once (later rule
wins); the per-rule counts above sum exactly to 310 and 472, so no overlap occurred.

Hard set (unlabelled): every non-HTTP signature + `min(1500, n)` random HTTP signatures not containing "gobuster":
7,691 signatures. Union with silver: **8,268 signatures per run**.

Watch list (mean p over matching signatures in silver ∪ hard):

| item | regex | sigs |
|---|---|---|
| beacon (114 team hosts → 10.193.202.204) | `-> 10\.193\.202\.204:80 expected=HTTP` | 1 |
| SSH login from the gobuster host | `^SSH 10\.198\.226\.77:\d+ .*auth_success=True` | 2 |
| exe pushed by 10.234.234.234 | `^FILE 10\.234\.234\.234 .*x-dosexec` | 1 |
| team box → pastebin.com | `server_name=pastebin\.com` | 1 |
| WordPress ip-api.com lookups (benign?) | `GET ip-api\.com/json/` | 823 |
| SQLi notice | `SQL_Injection_Attacker` | 1 |

## Procedure

- Each run: all three Macs serve the same model (`POST /load`; the queue aborts a model unless all three confirm);
  `bakeoff.py run` sends batches of 20 to 3 URLs × 2 threads; speed (`per_s`) is therefore 3-GPU throughput.
- Plain runs: production prompt (1/0 digits, PIPELINE.md §4), `p = probs["yes"]`.
- Debiased runs (`--debias`): the same question asked twice with `options=["malicious","benign"]` and
  `["benign","malicious"]` (menu `Options: A=…, B=…. Reply with only the letter.`); `p` = mean of the two
  `P(malicious)`, coverage = mean. This cancels a preference for answer position/letter but is a *different prompt
  format* from the plain runs, and costs 2 forward passes.
- Foundation-Sec was converted locally (INFRA.md); all others are mlx-community 4-bit builds (Gemma-3-4B is QAT).
- Order/timing: qwen 4-bit (≈15:05-15:24), 4-bit→8-bit (15:25-15:39), [SSH outage 15:25-18:16 stalled the MacBook
  orchestrator], 9B (18:36-19:03), gemma-12B (19:13-19:54), then the mac1 queue: llama 19:55, foundation-sec 20:08,
  granite 20:28, gemma-4B 20:36, back to qwen 20:50; debiased queue: foundation-sec 20:54, llama 21:33, granite 22:00,
  qwen 22:16, gemma-12B 22:45 (still running at time of writing → **pending**).

## Metrics

On silver rows only: **AUC** = P(score of random label-1 row > random label-0 row), ties count 0.5. **P@t / R@t** =
precision/recall of `p ≥ t` (unweighted; t = 0.5, 0.8). On all rows: **cov** = mean coverage (probability mass on the
answer tokens; >1.0 possible from float rounding). **spread** = p90 − p10 of scores on the hard set (0 = says the same
thing to everything). Per-rule = share of that rule's rows with p ≥ 0.5.

P/R at fixed thresholds depend on calibration; debiasing averages two answers and pulls scores toward the middle, so
**AUC is the comparable number across runs**.

## Results

| run | sig/s | minutes | AUC | P@.5 | R@.5 | P@.8 | R@.8 | cov | spread |
|---|---|---|---|---|---|---|---|---|---|
| qwen3.5-4b-4bit (production) | 9.3 | unknown (≈15) | 0.997 | 94% | 99% | 99% | 99% | 0.99 | 0.77 |
| qwen3.5-4b-4bit-debiased | 4.7 | 29.4 | **0.998** | 93% | 99% | 99% | 98% | 1.00 | 0.55 |
| qwen3.5-4b-8bit | 9.4 | 14.6 | 0.996 | 97% | 99% | 99% | 98% | 1.00 | 0.82 |
| qwen3.5-9b-4bit | 5.2 | 26.7 | 0.997 | 98% | 99% | 100% | 98% | 0.99 | 0.72 |
| llama-3.1-8b-instruct-4bit | 10.2 | 13.5 | 0.967 | 100% | 1% | 100% | 1% | 0.92 | 0.22 |
| llama-3.1-8b-instruct-4bit-debiased | 5.1 | 27.0 | 0.992 | 43% | 100% | 90% | 99% | 1.00 | 0.52 |
| foundation-sec-8b-instruct-4bit | 7.1 | 19.4 | 0.992 | 97% | 30% | 100% | 2% | 1.00 | 0.78 |
| foundation-sec-8b-instruct-4bit-debiased | 3.6 | 38.7 | 0.985 | 96% | 100% | 73% | 4% | 1.01 | 0.86 |
| gemma-3-4b-it-qat-4bit | 10.0 | 13.7 | 0.924 | 61% | 100% | 69% | 100% | 1.01 | 0.99 |
| gemma-3-12b-it-4bit | 3.3 | 41.4 | 0.897 | 71% | 4% | 71% | 4% | 1.01 | 1.00 |
| gemma-3-12b-it-4bit-debiased | pending | | | | | | | | |
| granite-4.0-h-tiny-4bit | 17.6 | 7.8 | 0.628 | 45% | 99% | 49% | 70% | 1.00 | 0.34 |
| granite-4.0-h-tiny-4bit-debiased | 8.8 | 15.7 | 0.513 | 40% | 38% | 38% | 3% | 1.00 | 0.51 |

Per rule (share scored ≥ 0.5; FS = Foundation-Sec, d = debiased):

| rule | FS d | FS | G12 | G4 | Gr d | Gr | L d | L | Q4 d | Q4 | Q4-8b | Q9 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| OS update (0) | 2% | 0% | 0% | 57% | 36% | 83% | 94% | 0% | 0% | 0% | 0% | 0% |
| attack tool UA (1) | 100% | 30% | 1% | 100% | 38% | 100% | 100% | 1% | 100% | 100% | 100% | 100% |
| beacon (1) | 100% | 0% | 0% | 0% | 100% | 100% | 100% | 0% | 100% | 100% | 100% | 100% |
| big-vendor DNS/TLS (0) | 1% | 0% | 0% | 9% | 49% | 89% | 59% | 0% | 2% | 2% | 0% | 0% |
| exe from 10.234.234.234 (1) | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 0% | 100% | 100% | 100% | 100% |
| mDNS/LLMNR (0) | 9% | 5% | 6% | 22% | 25% | 62% | 91% | 0% | 34% | 28% | 16% | 8% |
| nmap probe (1) | 83% | 17% | 100% | 100% | 17% | 83% | 100% | 0% | 67% | 67% | 67% | 67% |
| zeek detection (1) | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% |

Watch list (mean p):

| item | FS d | FS | G12 | G4 | Gr d | Gr | L d | L | Q4 d | Q4 | Q4-8b | Q9 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| beacon | 0.71 | 0.27 | 0.02 | 0.05 | 1.00 | 1.00 | 0.94 | 0.10 | 0.62 | 0.80 | 0.76 | 0.59 |
| SSH login from gobuster host | 0.48 | 0.17 | 1.00 | 0.99 | 0.53 | 0.74 | 0.76 | 0.05 | 0.26 | 0.13 | 0.20 | 0.09 |
| exe from 10.234.234.234 | 0.97 | 0.90 | 1.00 | 0.99 | 1.00 | 1.00 | 1.00 | 0.46 | 0.97 | 0.93 | 0.88 | 0.78 |
| team box → pastebin | 0.52 | 0.10 | 0.00 | 0.00 | 0.57 | 0.94 | 0.64 | 0.03 | 0.65 | 0.87 | 0.50 | 0.10 |
| ip-api.com lookups (823) | 0.30 | 0.13 | 0.03 | 0.82 | 0.62 | 0.85 | 0.75 | 0.05 | 0.48 | 0.35 | 0.50 | 0.28 |
| SQLi notice | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 0.99 | 1.00 | 0.99 | 0.99 | 1.00 |

Hard-set disagreement (signatures with |Δp| > 0.3; the report compares every run with the alphabetically first run):
- vs qwen3.5-4b-4bit (report generated 19:13 with only the Qwen runs): 8-bit 26 (16 higher / 10 lower); 9B 172 (16 / 156).
- vs foundation-sec-debiased (final report): FS plain 741 (0 / 741); Gemma-12B 1,434 (59 / 1,375); Gemma-4B 2,146
  (1,389 / 757); Granite debiased 2,408 (2,352 / 56); Granite 3,577 (3,566 / 11); Llama debiased 3,001 (3,001 / 0);
  Llama 4,409 (2 / 4,407); Qwen-4B debiased 341 (150 / 191); Qwen-4B 306 (51 / 255); Qwen-4B-8bit 613 (203 / 410);
  Qwen-9B 796 (56 / 740).
Notable single cases: 9B raised `GET /api/debug/exec?cmd=id` (+0.58) and dropped pastebin (−0.77); the three Qwen
variants disagree most on Splunk `POST …/splunkd/__raw/services/search…` from 10.0.31.17.

## Findings

1. Qwen3.5-4B-4bit is not beaten on the silver set: AUC 0.997 (debiased 0.998, 9B 0.997, 8-bit 0.996). Differences
   among Qwen variants are within noise for 782 rows.
2. Every non-Qwen model is strongly skewed under the production prompt: Llama-8B, Gemma-12B and Foundation-Sec
   toward "0" (R@.5 1%, 4%, 30%); Granite and Gemma-4B toward "1" (57-83% of OS updates flagged).
3. Debiasing restores Llama (AUC 0.967 → 0.992) and makes Foundation-Sec usable at 0.5 (R 30% → 100%, P 96%), but
   neither passes Qwen's AUC; Granite is near random either way (0.628 / 0.513).
4. Security pre-training helps within a family: Foundation-Sec vs its base Llama-3.1-8B, plain: AUC 0.992 vs 0.967,
   R@.5 30% vs 1%, exe 0.90 vs 0.46.
5. Model size does not help within Qwen (9B = 4B on AUC, 1.8× slower, systematically lower scores on the hard set).
6. The known context-dependent miss (SSH login from the gobuster host) is missed by all Qwen runs (0.09-0.26) and
   caught by both Gemmas (0.99-1.00) and debiased Llama (0.76); `p_context` handles it independently of the model.
7. Speed: Granite 17.6/s fastest but unusable; among usable runs Qwen-4B plain 9.3/s is the best accuracy per second.

## Threats to validity

1. **Prompt tuned on Qwen.** Question wording, the "1 for yes / 0 for no" format, the system line and
   `enable_thinking=False` were chosen by iterating on Qwen (10/10 on the demo set). The one-sided skews in finding 2
   are evidence that the format, not only the model, drives results. Debiasing only removes position/letter bias; it
   does not give each model its best format (words, few-shot examples).
2. **Silver set dominated by one skill.** 300 of 310 positives are the "attack tool UA" rule, i.e. recognising
   gobuster/WPScan/sqlmap/Nmap strings in a user agent; 300 of 472 negatives are OS-update user agents. Pooled AUC
   mostly measures UA-string recognition. Per-rule results and a macro average are needed (FAIRNESS-PLAN.md).
3. **Watch list chosen from Qwen's output.** The beacon, pastebin and exe were found because Qwen scored them high;
   scoring high on them partly measures agreement with Qwen. (The SSH login is the opposite case: a Qwen miss.)
4. **Event text shaped around Qwen.** The events_lib renderings and aggregation were refined while reading Qwen's
   scores.
5. **No human labels.** The silver rules label only easy, unambiguous rows; the hard set is unlabelled. The 200-row
   labelling sample (RUNS.md R5) has only gpt-oss labels, which were shown to be inconsistent. Host roles
   (`hosts.csv`) were not filled.
6. Smaller issues: single seed and single eval set; one quantisation per model (except Qwen 4/8-bit); Foundation-Sec
   converted locally with defaults; HF model revisions not pinned; the thermal state changed during the debiased runs
   (INFRA.md), which could affect speed but not scores.
