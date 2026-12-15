# Pipeline: pcap → verdicts → dataset

Exact behaviour of the whole-day pipeline as of commit `97d0491` (2026-09-23). Code paths are relative to `mac-cluster/`.
Operational commands are in [INFRA.md](INFRA.md); results in [RUNS.md](RUNS.md).

```
pcap.gz ──gzip -dc──▶ zeek -C -r - ingest.zeek ──▶ *.log (JSON) ──events_lib.events()──▶ events/<pcap>.jsonl.gz
   (day_ingest.py, one process per Mac, 1/3 of the day's files each)                          │
                                                                                              ▼
            follow_classify.py (per Mac) ── new signatures ──▶ qclassd ×3 (one per Mac) ──▶ verdicts/<model>/verdicts-<host>.jsonl
                                                                                              │
            day_classify.py (mac1): merge verdicts, classify leftovers, p_context ──▶ dataset/{events.jsonl.gz, signatures.csv,
                                                                                               findings.md, README.md, TIMING.md}
```

## 1. Input

- WRCCDC 2026 public captures, `https://archive.wrccdc.org/pcaps/2026/<comp>/`. `day.sh ingest` scrapes the directory
  listing with `grep -oE '[A-Za-z0-9._-]+\.pcap[A-Za-z0-9.]*' | sort -u`, then splits the file list round-robin
  (`awk 'NR % 3 == k'`) so each Mac spans the whole day rather than a contiguous block.
- Invitational 5 (`invitationals5`): 665 files, 151.7 GiB gzip-compressed (221/222/222 files; 50.2/50.62/50.91 GiB per Mac).
- One capture file ≈ 2-3 min of traffic (this is why Zeek thresholds were lowered, §2).

## 2. Zeek (`day_ingest.py`, `ingest.zeek`)

Command (per file, cwd = `OUT/zeek/<file>/`): `gzip -dc <pcap> | zeek -C -r - <abs path>/ingest.zeek`.
`-C` ignores checksums (capture-offloaded checksums are invalid). Pcaps are never stored uncompressed.

`ingest.zeek` (loaded on top of Zeek's default base scripts, Zeek 9.0.0):

| line | purpose |
|---|---|
| `@load policy/protocols/ssh/detect-bruteforcing` | `SSH::Password_Guessing` notices |
| `@load policy/protocols/http/detect-sql-injection` | `HTTP::SQL_Injection_Attacker` / `_Victim` notices |
| `@load policy/protocols/ssl/validate-certs` | `validation_status` in ssl.log, `SSL::Invalid_Server_Cert` notices |
| `@load policy/protocols/ftp/detect` | FTP site-exec style notices |
| `@load policy/misc/detect-traceroute` | `Traceroute::Detected` |
| `@load-sigs policy/frameworks/signatures/detect-windows-shells` | cleartext Windows shell banners → notice |
| `redef LogAscii::use_json = T;` | JSON logs |
| `redef SSH::password_guesses_limit = 10;` | default 30 per 30 min; lowered because one file is ~2-3 min |
| `redef HTTP::sqli_requests_threshold = 10;` | default 50 per 5 min; same reason |

Why not `site/local.zeek`: it loads `frameworks/files/detect-MHR`, which looks up every transferred file's hash with
Team Cymru over DNS: that sends competition-derived data off the machine and stalls offline runs. The explicit list
above keeps the useful detections without it.

Why a script file and not command-line args: Zeek parses any argv containing `=` as a redef *before* loading
scripts, so `HTTP::sqli_requests_threshold=10` on the command line fails with `unknown identifier` (observed).

Before commit `4a77cae` the command was `zeek -C -r - LogAscii::use_json=T` (base scripts only): no notice.log, no
`validation_status`, and analyzer/files/ssl logs were written but ignored by events_lib.

Logs produced per file (Inv5, v2): analyzer, conn, dhcp, dns, files, http, notice, ntlm, ntp, ocsp, packet_filter,
quic, rdp, smtp, ssh, ssl, tunnel, weird, x509 (+ kerberos, dce_rpc, smb_*, ldap when present). After event
extraction every `*.log` is gzipped in place and kept in `OUT/zeek/<file>/`; the pcap is kept in `OUT/pcap/`.

Measured Zeek cost with `ingest.zeek`: 4.4 s wall for one ~2-3 min pcap on an M2 Pro (single-file test, 2026-09-23).

## 3. Events (`events_lib.events(recs, window)`)

Records are bucketed into windows aligned to absolute time: `window_start = int(ts // W) * W`, W = 60 s for whole-day
runs (`day_ingest.py --window 60`), 5 s for `stream.py` (live). `events()` is called once per window with
`{log_name: [records]}` and returns `(signature_tuple, text, ts)`. The **signature** is what a verdict is cached and
shared on; the **text** is what the model reads. Text is truncated to 600 chars when stored.

Helpers: `fv(r, *keys)` renders `key=value` for non-empty fields (drops `None`, `""`, `"-"`, `[]`), using the last
dotted component of the key; `ep(r)` renders `orig_h:orig_p -> resp_h:resp_p`.

| type | Zeek log | signature tuple | text fields | aggregation |
|---|---|---|---|---|
| HTTP | http | `("HTTP", method, path[-60:], user_agent[:40])`; path = host+uri with query string removed | `HTTP ep method host+uri` + status_code, user_agent, request_body_len | none (one event per request) |
| SSH | ssh | `("SSH", client, auth_success)` | ep + auth_success, auth_attempts, client, server | none |
| FTP | ftp | `("FTP", user with trailing digits→*, resp_p)` | user, command, arg, reply_code | none |
| SMTP | smtp | `("SMTP", helo…, resp_p)` | helo, mailfrom, rcptto, subject | none |
| NTLM | ntlm | `("NTLM", username…, resp_p)` | username, domainname, success | none |
| KERBEROS | kerberos | `("KERBEROS", request_type…, resp_p)` | request_type, client, service, success | none |
| RDP | rdp | `("RDP", cookie…, resp_p)` | cookie, result | none |
| LDAP_SEARCH | ldap_search | `("LDAP_SEARCH", base_object…, resp_p)` | base_object, filter | none |
| DCE_RPC | dce_rpc | `("DCE_RPC", endpoint…, resp_p)` | endpoint, operation | none |
| DNS | dns (records with a query) | `("DNS", last two labels of query, qtype_name)` | `DNS orig -> resp query=` + qtype_name, rcode_name, answers, `count=n` | one event per (client, query, qtype) per window |
| WEIRD | weird | `("WEIRD", name)` | `WEIRD orig -> resp name=` + `count=n` | one per (name, orig, resp) per window |
| NOTICE | notice | `("NOTICE", note)` | `NOTICE src -> dst` + note, msg, sub (src/dst fall back to id.orig_h/id.resp_h) | none |
| PROTO-MISMATCH | analyzer (records with id.orig_h) | `("PROTO-MISMATCH", analyzer_name, "resp_h:resp_p")` | `PROTO-MISMATCH orig -> resp:port expected=<analyzer> failure=<reason[:40]>` + count | one per (orig, resp, port, analyzer, reason[:40]) per window |
| FILE | files, mime not matching `BORING_MIME` | `("FILE", mime_type, source)` | `FILE tx -> rx via <source> mime=` + filename, seen_bytes; tx/rx from `is_orig` | none |
| SSL | ssl | `("SSL", last two labels of server_name or "(no SNI)", resp_p, validation_status)` | ep + server_name, version, established, validation_status, count | one per (orig, resp, server_name, port, validation_status) per window |
| CONN | conn | scan/sweep: `("CONN", kind, src)`; normal: `("CONN", "normal", svc)` | `CONN-SUMMARY src made N connections to H hosts on P distinct ports in Ws; top ports …; states …` | one per source host per window |

The "…" in the app-log rows means: first kept field, stringified, with a trailing run of digits replaced by `*`
(`re.sub(r"\d+$", "*", …)`), so `admin1`/`admin2` share a verdict.

CONN details: `kind = "port-scan"` if distinct `port/proto` > 50, else `"host-sweep"` if distinct destinations > 20, else
`"normal"`. `svc` = sorted set (max 3) of the 6 most common ports that are < 1024 or in
`WELL_KNOWN = {1433, 3306, 3389, 5432, 5985, 5986, 6379, 8080, 8443, 9200}`; ephemeral ports are excluded because
they change every window and would make every normal summary a new signature. Top ports = 4 most common; states = 3
most common `conn_state`.

`BORING_MIME = ^(text/(html|plain|json|css|xml)|image/|application/(xml|ocsp|font|javascript|json)|None$)`. Rationale:
Inv5 files.log had 79,693 records, dominated by text/html (40,484), text/plain (11,474 + 5,662 SMTP), text/json (8,133);
kept types include `application/x-dosexec` (22 over HTTP), cab, debian packages, archives.

Not turned into events: dhcp, ntp, ocsp, x509, packet_filter, quic, tunnel. tunnel.log (4,710,896 records on Inv5)
is VXLAN `Tunnel::DISCOVER/CLOSE` on 10.1.3.x:4789, i.e. the capture fabric, not competition traffic.

Event row (`events/<pcap>.jsonl.gz`): `comp, file, window_start, ts, type, sig (json.dumps of the tuple), src, dst,
text`. src/dst come from `day_ingest.hosts(text)`: `TYPE src[:port] -> dst[:port] …` or `CONN-SUMMARY src …`
(dst = None). IPv4 `host:port` is split on the single colon; IPv6 is left as-is.

`priority(sig, text)` (used only by `stream.py`'s queue): 0 for non-normal CONN, auth/app types, NOTICE,
PROTO-MISMATCH, FILE, DNS queries longer than 50 chars, HTTP POST or status 401/403/404/500; 2 for normal CONN and
short DNS; 1 otherwise.

## 4. Classifier server (`qclassd.py`)

One process per Mac (`./qclass.sh start`, screen `qcd`), port 8097, bound to 127.0.0.1 and the Mac's two Thunderbolt
IPs. Model default `mlx-community/Qwen3.5-4B-4bit`, loaded with `mlx_lm.load`.

Prompt (built with the model's own chat template, `add_generation_prompt=True, enable_thinking=False`):

- system: `You are a classifier. Answer with exactly one option token and nothing else.`
- user: `Question: {question}\n{menu}\n\nText:\n{text}`
- question used everywhere (`follow_classify.py`, `day_classify.py`, `stream.py`, `bakeoff.py`):
  `Is this network event likely malicious or attacker activity (for example scanning, brute force, exploitation, command-and-control, lateral movement, or data exfiltration)?`
- menu when `options` is null: `Reply 1 for yes or 0 for no.` → codes `["1","0"]`, labels `["yes","no"]`.
- menu with options: `Options: A=<l1>, B=<l2>. Reply with only the letter.` → codes `A`, `B`, ….

Scoring: one forward pass; take the logits at the last position, softmax over the full vocabulary, read the
probabilities of the first token of each code (`tok.encode(code, add_special_tokens=False)[0]`).
`coverage = Σ p(code)`; reported `probs[label] = p(code)/coverage` (uniform if coverage = 0). So
`p_malicious = P("1") / (P("1") + P("0"))`. No sampling, no generation.

Prefix cache: the template is rendered with a marker in place of the text and split into `pre`/`post`. `pre`
(system + question + menu) is run once per (question, options) and its KV/state cache stored (LRU, 32 entries). Each
text deep-copies that cache and runs only `text + post`. Reason: Qwen3.5's linear-attention (ArraysCache) state
cannot be trimmed, so `mlx_lm.server` re-reads the whole prompt each request (~250 ms); with the copy, ~110 ms.

Concurrency: `ThreadingHTTPServer` (`request_queue_size = 16`, daemon threads) accepts many requests, but a single
`GPU` lock runs one forward pass at a time. Batching was measured worse (423 ms/event unbatched vs 696 ms at batch 8)
because prefill is compute-bound (~300-350 tok/s for the 4B) and padding wastes compute.

API: `POST /classify {"question", "options", "texts"}` → `{"results": [{"probs", "coverage"}], "ms", "model"}`;
`POST /load {"model"}` → frees the old model (`model = tok = None; prefixes.clear(); gc.collect(); mx.clear_cache()`),
loads the new one under the GPU lock, warms up, returns `{"model"}` (commit `9e9250f`). `server_bind` is overridden to
skip `socket.getfqdn()` (reverse DNS hung startup on mac2 when DNS was down).

## 5. Classifying as pcaps land (`follow_classify.py`, one per Mac)

- Reader thread: polls `OUT/events/*.jsonl.gz` every 15 s; for each new file collects signatures not yet in
  `verdict` and not `pending`, keeping the **longest** text per signature as its example, and queues them in batches
  of `--batch 20`. Stops when `ingest.log` contains `INGEST DONE` and no new files appeared.
- Workers: `--workers 2` threads **per classifier URL**. Every Mac's follower gets all three classifiers
  (`day.sh follow`): mac1 `127.0.0.1, 10.0.12.2, 10.0.13.3`; mac2 `127.0.0.1, 10.0.12.1, 10.0.23.3`; mac3
  `127.0.0.1, 10.0.13.1, 10.0.23.2`. So a Mac with no backlog of its own spends its GPU on the others' queues
  (work sharing). Each request retries 10× at 15 s; after that the batch is re-queued and that worker retires.
- Model guard: if a response's `model` ≠ `--model`, the batch is re-queued and that worker retires (commit `34c6087`).
- Output: `OUT/verdicts/<model basename, lowercased>/verdicts-<hostname>.jsonl` lines `{"sig", "p"}`, loaded at start
  (restart-safe). Progress line every 30 s; at the end `timing-follow-<host>.jsonl` and `FOLLOW DONE: …`.
- Known limitation: each follower only knows its own verdict file, so a signature appearing in two Macs' files is
  classified twice (Inv5 v1: 7,809 of 77,645 classifications = 10.1%, see RUNS.md).

## 6. Merge, leftovers, context, dataset (`day_classify.py`, on mac1)

`day.sh classify` first has mac1 pull mac2/mac3's `events/`, `verdicts/` and `timing-*.jsonl` over Thunderbolt
(rsync with absolute remote paths, forwarded agent), then runs `day_classify.py --model $MODEL --copy-seconds N`.

1. Signature table: every event file → per signature: type, event count, set of src hosts, first/last ts, longest text.
2. Verdicts: read `verdicts/<model>/verdicts.jsonl` + every `verdicts-*.jsonl` in that directory; a signature seen on
   several Macs keeps the **max** p. Leftovers are classified in batches of 50 over the three URLs (5 retries at 10 s);
   a model mismatch prints and `os._exit(1)`.
3. Source context (`p_context`, commit `71aa363`, tightened twice the same day):
   - A source host is **flagged** if it has ≥ `--src-min 5` distinct signatures with p ≥ 0.9, not counting type WEIRD.
     `src_max[h]` = max such p.
   - Per event: `p_context = max(p_malicious, --src-weight 0.9 × src_max[src])`.
   - Per signature (signatures.csv): `max(p, 0.9 × max over the signature's source hosts of src_max)`. Caveat: a
     signature shared by many hosts is lifted if any one of them is flagged (e.g. the `SSL::Invalid_Server_Cert`
     NOTICE, 4,350 events, p 0.50 → 0.89). Event-level values are the correct ones.
   - Whole-day maximum, not "so far" (acceptable for a retrospective dataset; `stream.py` does not use it).
   - Tightening 1 (exclude WEIRD): WEIRD's src is often the team's own server (e.g. `bad_HTTP_request`), which had
     flagged every team box. Tightening 2 (`--src-min 5`): single high-scoring requests (one browser hit) flagged whole
     team servers. Lifted-signature counts: 17,323 → 9,102 → 3,352 (RUNS.md).
4. Outputs in `OUT/dataset/`:
   - `events.jsonl.gz`: event row + `p_malicious`, `p_context` (4 dp), `time` (UTC ISO).
   - `signatures.csv`: `p_malicious, p_context, type, signature, events, source_hosts, first_seen, last_seen, example`,
     sorted by p_malicious desc.
   - `findings.md`: grouped findings table, "lifted by source context" (p < 0.5 and p_context ≥ 0.5; non-HTTP first,
     50 rows), top-100 signatures, top-25 examples. Grouping (`group(k)`): HTTP by user agent; DNS by registered
     domain; CONN by kind (`host-sweeps (all sources)`, `port-scans (all sources)`, `ordinary connection summaries`);
     PROTO-MISMATCH by analyzer + destination; others `TYPE key`. A group is listed if it has signatures ≥ 0.8;
     sorted by max p then events, top 60 (commit `ae05985`; before: ≥ 0.9, CONN per source, sorted by count, top 40).
   - `README.md`, `TIMING.md` (first classify record = the run; later ones listed as reruns).
   - `timing-classify.jsonl` gets one record per run (read, LLM, context, dataset seconds).

## 7. Verdict cache semantics

- Key = signature only, per model directory `verdicts/<model>/`. It does **not** include the question/prompt; a
  prompt change needs its own directory (not implemented; noted in FAIRNESS-PLAN.md).
- `day.sh archive <comp> <tag>` moves `events zeek dataset *.log timing-*.jsonl` to `runs/<tag>/` and leaves pcaps and
  `verdicts/` in place, so a rerun only pays for new signatures (v2: 11 m 39 s for the whole day).

## 8. Other paths that reuse this logic

- `stream.py` / `live.sh`: `zeek --pseudo-realtime` on mac1 writing into a directory that stream.py tails; 5 s
  windows; in-memory verdict cache + `priority()` queue; alerts at `--threshold 0.8` to stdout and `alerts.jsonl`.
- `build_events.py` + `classify.py --file` + `rank_events.py`: the original offline path (Inv6 1 GB run).
- `label.py`, `oss_label.py`, `bakeoff.py`: evaluation, see RUNS.md and BAKEOFF.md.
