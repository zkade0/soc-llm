# Plan: v5 (decode layer + signature hygiene)

Status: **run on its own after all (user request, 2026-09-28), before V6; also part A of V6-PLAN.md.** Originally drafted 2026-09-28 while v3/v4 ran (SENSORS-CONTEXT-PLAN.md). The change list below is frozen
**before** v5 runs; items found in the v3/v4 log review are added under "Additions from the v3/v4 review" with a
timestamp, and nothing is added after the first v5 result exists. Deviations go at the bottom.

## Why

The model reads encoded payloads badly. In v3 (partial, 194 files) **430 of 1,301 HTTP request bodies (33%) are
URL-encoded**, including the sqlmap injections (`name=Customer%27+AND+EXTRACTVALUE%287843%2CCONCAT%28...`). Zeek already
un-escapes URIs (b60-v1: 4 of 70,691 signatures still had `%xx`), so bodies are where decoding matters. No base64 that
decodes to readable text was found in b60-v1 (0 / 7,661 base64-looking strings) or the v3 bodies so far; the other
decoders are cheap insurance, not an expected big win.

A second, smaller problem: the body shape added to HTTP signatures in v3 keeps random form tokens
(`_token=gFFBNNYsiNXCg...`), so ordinary login/form POSTs get one signature each (251 such signatures in the first
194 files).

## Changes (v5 = the better of v3/v4 per SENSORS-CONTEXT-PLAN.md + these)

### 1. Decode layer (`events_lib.decode()`), applied before the text reaches the model

Order, each step only if it applies; at most 2 rounds (payloads are often double-encoded); output capped at 400 chars:

| step | when | how |
|---|---|---|
| URL | `%[0-9A-Fa-f]{2}` or `+` in a form body / query | `urllib.parse.unquote_plus` |
| base64 | a token of >= 16 chars from `[A-Za-z0-9+/=_-]` | `b64decode` (std and url-safe); keep only if >= 90% printable and >= 8 bytes |
| PowerShell | `-e`, `-enc`, `-EncodedCommand` followed by base64 | base64 -> UTF-16LE |
| JWT | `eyJ...\.eyJ...\.` | decode header + payload JSON (signature not needed) |
| gzip/deflate | body starts `\x1f\x8b` / zlib header (after base64) | `gzip`/`zlib` decompress, then printable check |
| hex | `(?:[0-9a-fA-F]{2}){8,}` inside a value | `bytes.fromhex`, printable check |
| DNS labels | label >= 20 chars in a DNS query | try base32 and hex on the label; printable check |

Presentation: the raw value stays, the decoded one is added, e.g.
`body='name=Customer%27+AND+EXTRACTVALUE...' decoded="name=Customer' AND EXTRACTVALUE(7843,CONCAT(..."`.
Nothing is removed, so decoding can only add information and stays auditable in `events.jsonl.gz`.

Safety: pure functions, no eval/exec, size caps, invalid input -> unchanged.

### 2. Signature hygiene

- Body shape is computed from the **decoded** body, and random-looking values are normalised: runs of
  `[A-Za-z0-9_-]{16,}` with both letters and digits -> `T`, numbers -> `N` (current rule), so `_token=<random>` login
  POSTs share one signature while `' AND EXTRACTVALUE(` stays distinct.

### 3. Out of scope, on purpose

- **Hash cracking** (NetNTLM responses, Kerberos tickets, leaked `/etc/shadow` hashes). The detection signal is that
  credential material moved (NTLMv1, RC4 Kerberos, shadow file in an HTTP response), which Zeek/Suricata already
  report; the cleartext password adds nothing to "is this event malicious", costs B60 time and would put cleartext
  credentials into prompts and datasets. A separate **credential-exposure report** (accounts seen in cleartext
  protocols, NTLMv1, roastable tickets; optional offline cracking of competition hashes) is possible later as its own
  analysis for the blue-team view, never as LLM input.
- **TLS decryption**: no session keys in the captures; JA4/JA4S, certificates and flow shape are the substitutes.

## Evaluation (pre-registered)

Hypothesis H5: decoding raises the scores of encoded attack payloads without raising benign POSTs.

1. Silver macro-AUC (bakeoff.py rules, 5 groups) on v5 vs its parent (v3 or v4, whichever is kept). Must not drop
   by more than 0.005.
2. **Encoded-attack set** (new, defined now): HTTP events whose decoded body or URI matches
   `(?i)(union\s+(all\s+)?select|extractvalue|updatexml|sleep\(|benchmark\(|xp_cmdshell|' or '|--\s|/etc/(passwd|shadow)|;\s*(wget|curl|bash|sh)\b|<script|\.\./)`
   and whose raw text does **not** match the same pattern (i.e. only visible after decoding). Measure: share scored
   >= 0.5, v5 vs parent. Expected: higher in v5.
3. **Benign POST control**: POSTs to login/form endpoints from team or scoring hosts with a decoded body matching
   none of the attack pattern; share >= 0.5 must not rise by more than 5 points.
4. Signature count and LLM minutes (TIMING.md); expected: fewer HTTP signatures than v3 (token normalisation).
5. Unit check: `python3 events_lib.py` runs an assert-based self-test of `decode()` (URL, double-URL, base64,
   PowerShell UTF-16LE, JWT, gzip, hex, junk input unchanged).

## Additions from the v3/v4 review (2026-09-28, before any v5 run)

v5's parent is **v3** (v4 failed its pre-registered check). Added:

4. **Drop capture-fabric noise:** `tunnel_max_changes_per_connection_exceeded` (445,744 WEIRD events, scored 0.80, the
   VXLAN capture network) is removed from events; `redef Tunnel::max_changes_per_connection` raised so Zeek stops raising
   it. Other WEIRD names stay.
5. **Make Zeek see HTTP on non-standard ports:** the C2 channel (1,510 completed connections to 10.213.37.72:443 in one
   file) has no protocol in conn.log and nothing in http.log; register the HTTP analyzer for 443/tcp and 8443/tcp in
   ingest.zeek (real TLS then fails the HTTP analyzer harmlessly). Check: http.log has the POSTs to 10.213.37.72.
6. **Resilience:** vLLM runs with `--restart unless-stopped`; follow_classify/day_classify wait for the classifier's
   health (up to 10 min) instead of giving up after 5 retries, so a GPU reset costs minutes, not a rerun.
7. **TIMING.md labels** name the machine that did the work instead of "mac1 / Thunderbolt".
8. **Context v2 is a separate, later experiment** (not in v5): event-level, rare tags only, e.g. "this flow has an
   attack-class Suricata alert", "this source attacked this same team in the previous hour", "this destination is a
   known C2 server (netmap.py red/c2 roles)"; never whole-host tags on every event.

Not changed in v5 (prompt changes need their own fairness run): few-shot examples for mDNS (61% flagged) and ad-tech
(24%) noise.

## Implementation notes (2026-09-28, code ready, not run)

- Decode layer and `shape_of()` in events_lib.py; self-test `python3 events_lib.py` passes (URL, double URL, base64,
  PowerShell UTF-16LE, JWT, gzip-in-base64, hex, hex DNS labels; random tokens and plain text unchanged).
- #4: `Tunnel::max_changes_per_connection` cannot be raised that far (Zeek rejects it), so the weird is ignored via
  `Weird::actions` instead and also filtered in events_lib.py. One-file check (13:48 pcap): 1,828 -> 0 tunnel weirds.
- #5: HTTP registered on 443/8443. Same pcap: http.log now has 1,515 rows to 10.213.37.72:443, all `PRI *` = the
  HTTP/2 cleartext (h2c) connection preface, so the C2 channel is **gRPC over h2c**; the "non-HTTP on :80" beacon to
  10.193.202.204 turns out to be h2c too. Zeek has no HTTP/2 parser (preface only; Suricata parses HTTP/2). Real TLS on
  443 is unaffected (329 ssl.log rows before and after); the expected HTTP-analyzer failures on real TLS are filtered
  from PROTO-MISMATCH events (253 -> 252, i.e. back to the v3 count).
- #6: follow_classify retries 40 x 15 s, day_classify 60 x 10 s (~10 min) before giving a batch back.
- #7: TIMING.md rows name the host and the number of classifier URLs.
- Not run yet: the B60 is serving Qwen3.8-27B for other work (user request, 2026-09-28).

## Results (2026-09-28, B60 box, parent v3)

Whole day **1h 04m** on one box (ingest incl. Suricata 54-59 min per worker, follower 73,076 signatures in 63 min),
no classifier errors.

| measure (pre-registered) | v3 | v5 | pass? |
|---|---|---|---|
| 1 silver macro-AUC | 0.9990 | 0.9990 | yes (within 0.005) |
| 2 encoded-attack set, share >= 0.5 (n = 320) | 98.1% | **99.1%** | yes (small: most were already caught via tool user-agents) |
| 3 benign form/login POST control, share >= 0.5 | 89.3% | 83.3% | yes (did not rise); caveat: all 335 such POSTs come from 10.0.31.17, whose role (red vs scoring engine) is unresolved |
| 4 HTTP signatures | 65,625 | 65,790 | **no** (+165: decoded bodies add shapes faster than token normalisation removes them) |
| 5 decode self-test | - | passes | yes |
| FP proxies (eval_run.py) | 0.1 / 3.5 / 60.9 / 24.4% | 0.1 / 3.5 / 60.9 / 22.2% | unchanged / better |

Findings the plan did not anticipate:
- **Change #5 side effect:** trying HTTP on 443/8443 makes Zeek log HTTP weirds on real TLS: `bad_HTTP_request`
  75,379 -> 188,076, `line_terminated_with_single_CR` 468 -> 68,122, `unknown_HTTP_method` 75,351 -> 130,975 events,
  scored 0.71-0.98. LLM-only events >= 0.9 rose 182,834 -> 244,295 because of them. Fix in V6 part A.
- **C2 now visible to Zeek, but unscored:** 828,124 h2c preface events to 10.193.202.204 and 311,637 to 10.213.37.72
  all score exactly 0.50 = qclassd's fallback when neither answer token is in the top logprobs (coverage 0). The text
  `PRI * request_body_len=0` gives the model nothing. Fix in V6 part A.

**Decision.** v5's changes are kept (measures 1, 2, 3, 5 pass; 4 fails on a minor expectation), with the two fixes
above added to V6 part A before the next run.

## Deviations

- 2026-09-28: briefly folded into V6 (not run alone), then run standalone at the user's request; V6's part A
  measures are therefore taken from this run.
