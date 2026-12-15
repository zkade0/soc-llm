# S1 — Suricata + ET Open as a second sensor on inv5 (2026-11-04)

V8-PLAN.md S1, plus R5's deferred Suricata-alone baseline. Raw report: [S1-RESULTS.txt](S1-RESULTS.txt) (`s1.py`).
**inv5 only**: inv4's pcaps are no longer on the Macs (3 files left), and re-downloading was ruled out.

## Setup

- Suricata 8.0.8 (Homebrew) + ET Open via `suricata-update`: 53,285 rules enabled on all three Macs.
- `scripts/suricata-disable.conf` turns off Suricata's 23 decoder checksum rules: the capture leaves checksums unset
  (NIC offload), so they fired on every packet (53k of 53k alerts on a test file). Zeek is run with `-C` for the same
  reason.
- `scripts/suricata-run` (the wrapper `day_ingest.py` calls) sets **HOME_NET = 10.100.0.0/16** (the team network).
  Suricata's default (all RFC 1918) would put the red team, also on 10.x, inside "home" and EXTERNAL_NET rules would
  never fire.
- `scripts/s1_ingest.sh`: re-ingest of all 665 inv5 pcaps **read in place** from `~/wrccdc/invitationals5/pcap`,
  with the production ingest code copied unchanged, writing only to `~/v8/invitationals5`. 42–45 min per Mac;
  2,406,147 events. Source pcaps verified untouched (counts; MD5 on test files).

## Results

**1. Not a clean A/B against the presentation dataset.** Besides the new ALERT / H2 / SMB records, HTTP events rose by
312k and WEIRD fell by 446k, although the code on the Macs equals the repo: the September inv5 dataset predates later
ingest changes (most likely V6's handling of HTTP on TLS ports). So every S1 comparison below is made *within* the
new run (with vs without Suricata records), or uses only the old signatures' verdicts.

**2. What Suricata adds:** 142,813 ALERT events, 133,889 HTTP/2 (H2) and 345 SMB records. Only 12,284 alerts (9 %) are
attack categories (netmap.py's list); the rest are "Potentially Bad Traffic" (mostly `ET INFO HTTP traffic on port
443 (POST)`), external-IP lookups and protocol decode noise. Top attack-category rules: SSH scan (4,050), `/etc/passwd`
returned over HTTP (2,527 + 2,501), 403 Forbidden (1,085), MySQL / VNC scans, chmod in URI, SQL-injection and PHP
remote-file-inclusion attempts. By source: team hosts 6,675, unlisted 4,154, red 1,345, C2 110.

**3. Suricata breaks the scoring-engine rule.** The 40 hand-labelled host-sweep rows are all the benign scoring
engine (corrected labels).

| rule's "red evidence" | called benign | accuracy |
|---|---|---|
| Zeek only (today) | 40 / 40 | **100 %** |
| + any Suricata alert (what scoring_audit.py does once ALERT events exist) | 0 / 40 | **0 %** |
| + attack-category alerts only | 1 / 40 | 2 % |

39 of the 40 scoring-engine sources raise an attack-category alert: `ET SCAN Potential SSH Scan` (its SSH checks
across every team trip the rule's connection-rate threshold), `Fake Googlebot UA` (its web checks), plus INFO alerts
for its Go SSH client and its mail checks ("possible spambot"). Suricata's scan rules count connections, and the
scoring engine connects to everything by design — Suricata cannot tell it from a scanner.

**4. Suricata alone ties the 4B** on the 199 hand labels (score = strongest alert raised by the signature's source
that day).

| method | sample AUC | whole-day AUC | vs 4B (DeLong, sample) |
|---|---|---|---|
| 4B (cold) | 0.758 [0.672–0.836] | 0.973 [0.939–0.991] | — |
| Suricata, any alert | 0.759 [0.664–0.843] | 0.923 [0.883–0.951] | +0.001, p = 0.98 |
| Suricata, attack categories | 0.767 [0.681–0.846] | 0.919 [0.874–0.950] | +0.009, p = 0.82 |
| max(4B, Suricata attack) | 0.772 [0.683–0.849] | 0.917 [0.870–0.950] | +0.013, p = 0.73 |

**5. No regression for the 4B.** The 4B scored the 244 new Suricata signatures (78 at ≥ 0.9). Recomputing
day_classify.py's `p_context` (verified: reproduces the stored value on 199 / 199 labelled signatures) with them
added: sample AUC 0.768 → 0.772 (+0.004, p = 0.62), whole-day 0.976 → 0.976; 29 of 199 labelled scores changed.

## Against the S1 criteria

- **ALERT events appear — met** (142,813).
- **Scoring-engine rule's precision does not drop — fails, badly, if Suricata alerts count as red evidence** (100 %
  → 0 %). The fix is to keep the rule's red evidence Zeek-only (attack-tool UA + Zeek notices), which is what it
  is today; `scoring_audit.py` must not start counting ALERT events. Tuning an exclusion list of the scoring
  engine's own alerts on these 40 rows would be fitting to the test set.
- **No net AUC regression on the 4B — met** (+0.004, not significant).

## What this says

Suricata is a reasonable *independent* detector — on hard cases it ranks as well as the 4B with no model at all —
but it adds almost nothing on top of the 4B (+0.013, not significant), and its connection-rate scan rules
misclassify the scoring engine, the single biggest benign actor in CCDC traffic. Its most useful outputs here are
specific content hits (`/etc/passwd` in an HTTP response, SQLi in a request body, RFI attempts) and the HTTP/2
records Zeek cannot parse. Use it as one labelling function among several (R2), not as red evidence.

## Caveats

- One event; 49 malicious hand labels, so CIs are wide and "ties" means "no detectable difference", not "equal".
- The Suricata score is host-level (any alert by the source that day) — the same kind of lift as `p_context`, not a
  per-event verdict.
- Data: new events and the 244 verdicts are in `datasets/v8/invitationals5-s1/` (local, gitignored); the
  presentation inv5 dataset was only read.
