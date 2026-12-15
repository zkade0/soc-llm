# Improvement backlog

Running notes on things that could make the pipeline better. Nothing here is active — the ingest is deliberately
kept **consistent with the inv5/inv6 baseline** (see docs/LABELING.md, V5/V6/V7-PLAN.md). Anything that adds signal
should be paired with a re-ingest of the baseline days so comparisons stay apples-to-apples.

## Sensor coverage (verified absent 2026-11-02; also absent in inv5, so not regressions)

- **Suricata second sensor.** `suricata-run`/`suricata` not installed; `day_ingest.process()` skips it via
  `shutil.which("suricata-run")`, so there are **no ALERT events** and `scoring_audit.py`'s "red evidence" leans on
  attack-tool UA (http.log) + Zeek `notice.log` only. ET Open alerts would be an independent attacker-evidence
  stream and would catch scanners/exploits Zeek's own scripts miss. *Add:* `brew install suricata`, restore the
  `suricata-run` wrapper + ET Open ruleset, re-ingest inv5 for comparability. Risk if skipped: a real scanner that
  only Suricata would flag could pass `scoring_audit`'s no-red-evidence test and be mislabeled as the scoring engine.
- **JA4 / ja4ssh fingerprints.** FoxIO JA4 Zeek plugin not loaded → no `ja4ssh.log`. `events_lib.py` already consumes
  `recs["ja4ssh"]` (it just no-ops today), so loading the plugin would immediately enrich SSH events with client/
  session fingerprints useful for C2 / tool identification. *Add:* install the JA4 zkg package, `@load` it in
  `ingest.zeek`.
- **YARA rule matching.** `yara` python module + `yara/rules.bin` absent, so `day_ingest`'s `_RULES` is None and every
  `yara.log` record is `"yara": []`. Zeek still extracts + SHA256s executables/scripts (base/files/extract+hash), so
  the plumbing and hashes are there — only rule hits are missing. *Add:* `pip install yara-python`, compile a ruleset
  to `yara/rules.bin`. Would flag known-malicious dropped binaries/webshells.

## Signature granularity does not generalize across captures (found 2026-11-03, multi-event 4B run)

Running the 4B classifier across quals + inv2/3/4 surfaced a real generalisation failure in the **signature**
(the dedup key the 4B scores once per distinct value). Distinct-signature counts:

| event | events | distinct sigs | dedup | HTTP events → HTTP sigs |
|---|--:|--:|--:|--|
| inv2 | 1.29M | 57,716 | 22× | 483k → 50.6k |
| inv5 (baseline) | 2.26M | 70,691 | 32× | 1.11M → 64.5k |
| **quals** | 4.70M | **1,802,318** | 2.6× | 3.61M → **1.80M** |
| **inv3** | 12.3M | **4,485,067** | 2.7× | 10.7M → **4.48M** |

Cause: the HTTP signature is `["HTTP", method, path, UA-prefix]`, and **path brute-forcing** (gobuster-style content
discovery) hits a *unique URL every request*, so each hit becomes a new signature. inv3 is the extreme — 4.48M sigs,
almost all appearing exactly twice. At the measured 4B rate (~6–15 sig/s across 3 Macs, GPU-bound on text length),
classifying 1.8–4.5M signatures is ~hours–days and, worse, **pointless**: a path sweep is *one* finding
(web content scanning from host X), not a million.

**This is the cost-model thesis in miniature** (docs/COST.md, "fewer richer units"): per-signature LLM triage is the
right tool for the *deduped, bounded* signature space, but the high-cardinality brute-force tail is a **source-level
behaviour** that `flow_profile.py` already collapses into one `scan?` profile per source. Event-coverage is the wrong
metric for brute-force-heavy captures (quals tops out ~67%, inv3 ~37% no matter the threshold) — the meaningful unit
is the recurring distinct signature, not the event.

*Applied now:* `day_classify.py --min-events N` (and `--max-sigs N`) — classify only signatures seen ≥ N times
(used N=10 across all four events; the single-hit tail is left to behavioural triage and reported as such). *Better
long-term:* coarsen the HTTP path in the signature itself (collapse scanner/enumeration paths to a template when the
UA is a known tool or the (method, UA) group's path cardinality is high), re-ingest the baseline for comparability.
Deck: this is the "signatures don't generalize → behavioural triage earns its keep" beat in the multi-event section.

## Signal captured but unused

- **known_services.log / software.log** are produced by `ingest.zeek` but `events_lib.py` turns neither into events.
  Candidates for: feeding `netmap.py` role inference (which host offers which service → server vs client vs scanner),
  an asset inventory, or version-based vuln hints (software.log carries client/server product + version).

## Ingest robustness / ops

- **Dependency drift in `day.sh`.** `day_ingest.py` imported `pcapjoin.py` (Sep 29) but the scp list wasn't updated,
  so a fresh checkout failed every file with `ModuleNotFoundError` (fixed in e9b4ce9). Better: have `day_ingest`
  declare its local deps, or ship the whole module dir, so adding an import can't silently break ingest.
- **Hardcoded interpreter path.** `day.sh` / `run_chain.sh` use
  `/Library/Frameworks/Python.framework/Versions/3.12/bin/python3`. Brittle if Python moves; prefer a configurable
  `PY` or a pinned venv.
- **Chain watchdog.** The per-Mac `screen -S chain` runners (run_chain.sh) survive laptop disconnect but have no
  self-heal: if a chain's screen dies mid-run nothing relaunches it. A tiny launchd/cron watchdog that restarts a
  dead chain (day_ingest is resumable, so it's safe) would make long sweeps fully unattended.
- **Status over Tailscale.** `day.sh status` still uses LAN IPs; macOS Remote Login is off on these Macs so LAN :22
  is refused. Point status (and any monitoring) at the Tailscale IPs, like cluster.sh now does.

## Throughput

- **Ingest is download-bound, Macs ~85% idle (GPU 0%).** Measured 2026-11-02: ~106 MB/s aggregate across 3 Macs,
  load ~2 of ~10–12 cores, 1.5 GB RAM used. More per-Mac parallelism (deeper prefetch / concurrent Zeek on several
  pcaps) would only help if the source were faster — the archive's per-file speed + the shared uplink are the cap.
  The real unlock would be a **local mirror of archive.wrccdc.org** on the LAN; then the Macs' idle CPU could be put
  to work and ingest would be many times faster.

## Methodology (from the validation work)

- **Multi-event validation** (this sweep: quals + inv2/3/4) addresses the bake-off's single-eval-set / single-seed
  validity threat — run `scoring_audit.py` + `beacon.py --eval` across all events once ingested.
- **scoring-engine rule** (docs/LABELING.md) is validated LLM-free on inv5 (40/40) and generalizes to inv6
  (1820/2690). Confirm it holds on the four new events; note any event where "no red evidence" is weakened by the
  missing Suricata stream.
- **40-label flip** for inv5 remains a proposal pending confirmation; re-running evals under corrected labels is
  gated on that.
