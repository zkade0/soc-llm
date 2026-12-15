# Plan: v6 = v5 changes + more of the data + incident layer (one run)

Status: **pre-registration draft, written 2026-09-28, nothing run.** v5 is not run on its own; its changes (V5-PLAN.md,
code in 7a84c63) are part A of this run. Parent run: **v3** (SENSORS-CONTEXT-PLAN.md; v4's host-context design failed).
Each part keeps its own measure below so the combined run still shows what each part contributed. The change list is
frozen before the run; deviations go at the bottom with a timestamp.

## Why

v3/v5 judge events one at a time, from part of what the sensors produce. The day's logs (Inv5, v3 run) hold much more:
Suricata protocol records (only its 3.4M alerts are used), `ja4ssh.log` 63,699, `software.log` 158,087,
`known_services.log` 125,916, `x509.log` 10,834, `dhcp.log` 4,985, `pe.log` 60, and `conn.log` 14.3M rows that reach
the model only as per-minute summaries. And "find everything" in a CCDC means incidents (which host was compromised,
when, how, what it did next), not a ranked list of events.

## Part A: v5 changes (already implemented)

Decode layer, token-normalised body shapes, capture-fabric tunnel weirds ignored, Zeek HTTP on 443/8443 (C2 is gRPC
over h2c), ~10-minute classifier retries, host-agnostic TIMING labels. Measures: V5-PLAN.md "Evaluation" 1-5, unchanged.

### Part A additions from the v5 run (2026-09-28, before any v6 run)

- A1: drop Zeek HTTP weirds (`bad_HTTP_request`, `unknown_HTTP_method`, `line_terminated_with_single_CR`, ...) on
  443/8443 when the connection's service is ssl, like the analyzer failures already dropped.
- A2: HTTP `PRI *` events are written as "cleartext HTTP/2 (h2c) connection preface on port N" (+ gRPC detail from B1).
- A3: a classifier answer with coverage < 0.05 (neither answer token in the top 20) is stored as unscored (null) and
  counted, never as 0.50; measure: unscored share, target < 1% of signatures.

## Part B: more of the data (per-event, 4B model as in v3)

| # | source | becomes | notes |
|---|---|---|---|
| B1 | Suricata `http2`, `smb`, `fileinfo`, `anomaly` records (eve.json; today discarded) | events **H2** (method, :path, authority, content-type, status; gRPC service/method when `application/grpc`), **SMB** (command, share, filename), file facts merged into FILE (filename, magic, sha256, size) | per-window dedup like DNS; gives the content of the h2c C2 channel that Zeek cannot parse |
| B2 | `ja4ssh.log` | SSH event gains `session=` interactive / file-transfer / tunnel / unknown, from the JA4SSH packet-size and ACK pattern (FoxIO's documented reading) | tells a human typing on a box from a scoring check, without decrypting |
| B3 | `x509.log` | SSL event gains subject CN, issuer CN, self-signed flag, validity days | self-signed/odd certs on attacker infrastructure |
| B4 | `known_services.log` | event **NEW-SERVICE** when a team host starts offering a port/service after its first hour | backdoor listeners, bind shells |
| B5 | `conn.log` (day-level, in context.py's pass) | events **LATERAL** (first internal->internal connection on 22/135/139/445/3389/5985/5986 between two team hosts of the same team) and **VOLUME** (host's outbound bytes in a 10-min bucket > 20x its own median, >= 50 MB) | lateral movement and exfiltration; both are rare by construction (unlike v4's tags) |
| B6 | Zeek file extraction of executables and scripts (x-dosexec, x-executable, x-elf, x-sh, x-python, zip; <= 20 MB) + **YARA** (signature-base, open rules; plus one local rule set for C2 frameworks seen in CCDCs: Realm/imix, Sliver, Havoc, Mythic) | FILE event gains `sha256=` and `yara=` rule names | offline only: no hash lookups to online services |
| B7 | `software.log`, `dhcp.log` | not per-event: host inventory (software + versions, DHCP host name) for part C and the network map | |

Not in B: hash cracking and TLS decryption (V5-PLAN.md "Out of scope"); new model training.

## Part C: incident layer (host timelines + Qwen3.8-27B)

C1. **Host timeline** (`timeline.py`), one per team host (Inv5: 484), chronological and compressed to key moments:
first/last seen, DHCP name, services offered (and NEW-SERVICE), inbound attack-class Suricata alerts and Zeek notices
(10-minute buckets), successful inbound logins (SSH/RDP/WinRM/SMB) with source role (netmap.py roles), interactive SSH
sessions (B2), files received (B6, with YARA hits), outbound beacons (start time, target, interval), LATERAL/VOLUME
events, and the 4B model's events >= 0.9 grouped by signature. Every line carries an evidence id
(`<type>:<events file>:<line>`). Capped at ~3,000 tokens per host; the cap and what was dropped are recorded.

C2. **Reviewer:** Qwen3.8-27B (the B60's llama-b60 container, OpenAI API on :8090; no model swap needed), one request
per host, fixed prompt (in this file before the run), JSON answer:
`{compromised: yes|no|unclear, confidence 0-1, first_evidence_time, initial_access, c2, lateral_movement,
persistence, evidence_ids: [...], summary}`. Temperature 0, reasoning allowed but capped (max_tokens 2,048).

C3. **Outputs:** `incidents.json` + `incidents.md` (per team: compromised hosts, timeline, evidence), host verdicts added
to the network-map viewer's details panel.

C4. **Second opinion on borderline signatures:** the 27B re-scores signatures the 4B put in 0.3-0.9 (capped at the
2,000 with the most events); reported as agreement, not used to overwrite the 4B score.

## Evaluation (pre-registered)

- **A:** V5-PLAN.md measures 1-5 (encoded-attack set up, benign POST control within +5 points, silver macro-AUC within
  0.005 of v3, fewer HTTP signatures, decode self-test).
- **B:** for each of B1-B6: count of new events/fields; findings.md groups that appear only because of it; FP proxies
  (eval_run.py) within +5 points of v3. Named checks: B1 shows the gRPC service/method names of the 10.213.37.72 and
  10.193.202.204 channels; B2 labels at least one session from a red-role host as interactive; B5 finds >= 1 LATERAL
  edge on a host that later beacons; B6 reports hashes for the executables pushed by 10.234.234.234 / 10.213.37.35.
- **C (incident layer):**
  1. **Evidence validity:** every cited `evidence_id` must exist and its timestamp must be <= the claimed time;
     invalid citations must be < 2% (hallucination check, fully automatic).
  2. **Recall proxy:** hosts that beacon to a netmap.py C2 server are compromised by definition; share of them marked
     `yes` (target >= 0.9).
  3. **False-positive proxy:** hosts never contacted by a red/C2-role host and with no attack-class alert; share marked
     `yes` (target <= 0.05).
  4. **Hand check:** 20 hosts, stratified (10 `yes`, 5 `no`, 5 `unclear`), checked by a person against the cited
     evidence; recorded as correct / partly / wrong. This is the first human-labelled measure in the project.
  5. **Teams:** number of the 25 competing teams with >= 1 compromised host found, vs. teams with C2 beacons.
  6. C4 agreement (27B vs 4B on borderline signatures, share on the same side of 0.5).
- **Cost:** ingest time (B6 adds extraction + YARA), 4B LLM time, 27B time (484 host reviews + <= 2,000 re-scores).

**Decision.** Parts are kept independently: A per V5-PLAN.md; each B item if it passes its named check without breaking
an FP proxy; C if evidence validity < 2%, recall proxy >= 0.9 and FP proxy <= 0.05; otherwise C's output is published
as exploratory only.

## Schedule on the B60 box

1. Ingest with parts A/B (CPU: Zeek, Suricata, extraction, YARA): no GPU, Qwen3.8 can keep running.
2. 4B classification: needs vLLM + Qwen3.5-4B on the B60 (~1-1.5 h); Qwen3.8 paused.
3. Timelines (CPU) and the 27B review + C4: back on Qwen3.8 (llama-b60), no swap beyond step 2.

## Implementation notes and pre-run observations (2026-09-28, before the v6 run)

Code: events_lib.py (A1 TLS-port HTTP weirds dropped, A2 `PRI *` in words, B1 H2/SMB events, B2 `ssh_session()`,
B3 leaf-cert facts, B6 sha256/YARA on FILE), day_ingest.py (Suricata HTTP/2 + SMB records kept; extracted files hashed,
YARA-scanned, stored once per sha256 in OUT/files/), ingest.zeek (extraction + SHA-256 for executables/scripts, not
.cab: Windows Update produced 150+ per pcap), day_events.py (B4/B5), qclassd*.py + follow/day_classify (A3), YARA =
signature-base (748 rule files) + yara/ccdc_c2.yar, timeline.py (C1), review.py (C2; the prompt is the SYSTEM/ASK text
in review.py at this commit, frozen), c4.py (C4), run-v6.sh.

Observed while building (Inv5 v5 logs, CPU-only tests):
- B1: Suricata HTTP/2 records name the C2's gRPC method: `/c2.C2/ClaimTasks` (8,286 calls to 10.193.202.204 and 3,030
  to 10.213.37.72 in the 13:48 pcap): Realm's task-polling RPC, i.e. the implant is Realm/imix, now from the traffic.
- B1 SMB: only NEGOTIATE / SESSION_SETUP / LOGOFF are visible (SMB3 encryption), so SMB adds little.
- B2: 62,477 of 63,699 JA4SSH values are empty (`c0s0_c0s0_c0s0`: sessions cut at pcap-file boundaries); low yield.
- B6: the shell script pushed by 10.234.234.234 (sha256 d61734c1...) matches `Persistence_Linux`.
- B4: first version flagged 280 "new services" (Zeek only knows a service once someone connects); restricted to
  uncommon ports -> 63, including port 112/tcp opened on 15 team hosts around 19:56 (candidate backdoor listener).
- B5: LATERAL = 0 on the v5 logs; VOLUME = 1: 10.100.101.17 sent 91 MB in 10 min at 17:50, 77 MB to 10.234.234.234.
- C1: merging repeats per 10-minute bucket still produced tens of thousands of moments per host (rotating attacker
  addresses); moments are merged across the whole day and non-red outside addresses collapsed to "rotating <role>
  addresses": median 3 lines, max 40, no host hits the cap.
- C2: the 27B server (llama-b60: 131k context, 4 slots) crashes with UR_RESULT_ERROR_OUT_OF_DEVICE_MEMORY when three
  ~3k-token reviews run in parallel (13 container restarts). Reviews therefore run one at a time (--par 1): ~13 s/host,
  0 restarts; 3-host test: all verdicts "yes", 15/15 cited evidence ids valid, times consistent.
- C4: Qwen3.8 through qclassd_gguf (raw prompt, few-shot D): coverage 0.997 on 12 events, 0.8 events/s.

## Deviations

- 2026-09-28, before any v6 run: v5 is run standalone first (user request); part A is evaluated on that run,
  and v6's parent becomes v5.
- 2026-09-28 8:44 PM: the first pass crashed after classification, in findings.md grouping (`g[3]` on the new 3-field
  `["HTTP","PRI",port]` signature); run-v6.sh then continued into phase 2 with no dataset (timeline/review/C4 ran on
  nothing). Fixed (day_classify.py group(); run-v6.sh now stops if dataset-v6 is missing) and resumed from the dataset
  build with run-v6-resume.sh; all 73,135 verdicts came from the cache (0 new 4B calls), so results are unaffected.
- 2026-09-29: serving changed under the plan (user's hardware change): a second B60 went in, llama-b60 was replaced by
  the user's vLLM `vllm-tp2` (same Qwen3.8-27B, GPTQ-Int4 + MTP, tensor parallel over both cards, :11444), and the 4B
  moved to `vllm-cls-tp2` (both cards; both models stay up together, see b60.sh). The v6 reviews above ran on
  llama-b60 (reasoning on, max_tokens 1,024, not the planned 2,048: 2 answers were cut off). All 418 reviews were
  then re-run on vllm-tp2 with reasoning off (review.py default now) into incidents-tp2.jsonl; both are reported below.
  4B classification and C4 were not re-run.

## Results (2026-09-29)

Run: Inv5, 2,405,392 events, 73,135 signatures, 1 h 12 m for ingest + 4B (v5: 1 h 04 m). Numbers from eval_run.py
(v5 vs v6) and eval_v6.py.

**A: kept.** Silver macro-AUC 0.9993 (v5 0.9990; attack-other 0.9951 -> 0.9965). Big-vendor DNS/TLS FP 3.5% -> 1.4%;
other FP proxies unchanged (OS update 0.1%, mDNS 60.9%, ad-tech 22.2%). A2: 1,139,761 h2c preface events, all
>= 0.5 (mean 0.80; v5 put these at exactly 0.50). A3: 0 unscored signatures (target < 1%). Watch list unchanged or up.
Detector coverage 0.970 -> 0.962 (still high; v6 has fewer events per window after A1).

**B, per item:**

| # | result | named check | decision |
|---|---|---|---|
| B1 | 133,890 H2 events, all >= 0.5; paths `/c2.C2/ClaimTasks` (75,251 to 10.193.202.204, 55,650 to 10.213.37.72) and `/c2.C2/ReportTaskOutput`; 345 SMB events (encrypted, little content) | gRPC names of both C2 channels: **pass** | keep |
| B2 | 1,222 SSH sessions labelled; 146 interactive, all 146 from red/C2-role hosts | >= 1 red-host interactive: **pass** | keep |
| B3 | 72 self-signed TLS events (all >= 0.5), 0 to red/C2 hosts | none named; no FP change | keep (cheap, low yield) |
| B4 | 63 NEW-SERVICE events, all >= 0.5; port 112/tcp on 15 hosts at ~19:56 (p 0.73) | none named | keep |
| B5 | LATERAL 0; VOLUME 1 (10.100.101.17, 91 MB in 10 min at 5:50 PM UTC, 77 MB to 10.234.234.234, p 0.997) | LATERAL on a later-beaconing host: **fail** | VOLUME keep; LATERAL kept in code but has found nothing on Inv5 (teams were attacked from outside, not host to host) |
| B6 | 256 FILE events with sha256, 18 with YARA hits: Realm_Imix_Agent 12 (from 10.213.37.35), mimikatz rules 3, Persistence_Linux 3; 49 hashed files from 10.234.234.234, 13 from 10.213.37.35 | hashes for both pushers: **pass** | keep |

LLM-only events >= 0.9 (no alert/notice on the same src, dst, window): 244,295 -> 259,570, mostly WEIRD (down 204k ->
151k after A1) and the new H2 C2 traffic (77,126).

**C (first pass, llama-b60, reasoning on):** 484 team hosts, 418 with a timeline, 66 with no key moments ("no").
Verdicts yes 151, no 321, unclear 10, 2 unparsed (cut off at 1,024 tokens).
1. Evidence validity: 1,418/1,418 cited ids valid (0% invalid, limit < 2%); claimed first time consistent 353/354.
2. Recall proxy: 115/116 hosts beaconing to a C2-role server marked yes (99%, target >= 90%); the miss was a cut-off answer.
3. FP proxy: 0/16 hosts never touched by red/C2 and without attack alerts marked yes (0%, target <= 5%).
4. Hand check: datasets/invitationals5-v6/handcheck.md (20 hosts), waiting for a person.
5. Teams: 25/25 with >= 1 compromised host found; 25/25 have C2 beacons; none missed.
6. C4: 27B and 4B on the same side of 0.5 for 58.6% of 2,000 borderline signatures; the 27B moved 754 down and 75 up
   (mostly HTTP 328, SSL 148, DNS 142): it is stricter than the 4B on borderline traffic.

**C decision: kept** (validity < 2%, recall >= 0.9, FP <= 0.05). The hand check (C-4) is still open, so the incident
verdicts are unvalidated by a person.

**C re-run (vllm-tp2, reasoning off; incidents-tp2.jsonl):** yes 156, no 312, unclear 16, 0 unparsed, 0 cut off;
median 5 s and 168 output tokens per host (4 at a time; ~35 min for 418 while the 4B stayed loaded).
1. Evidence validity 1,445/1,447 (0.14% invalid: two made-up ids, E2152152845 and E10465480); time-consistent 347/347.
2. Recall proxy 115/116 (99%). The two hosts the first pass could not answer (10.100.100.17, 10.100.110.17) are now
   yes, but 10.100.113.86 flipped yes -> no: the model called the ClaimTasks beacons to 10.193.202.204 "scoring
   engine traffic" although the timeline labels that address (c2). Without reasoning it can misread a role label.
3. FP proxy 0/16. 5. Teams 25/25.
Same verdict as the first pass on 397/418 hosts (95%); most changes are no -> unclear (8) and no -> yes (4).
Both passes meet C's criteria; the first pass stays the published one (incidents.md, viewer, hand check sample).
