# SOC-LLM multi-event visualizer

An interactive dashboard over all five WRCCDC 2026 events (qualifier + invitationals 2–5). Open
`index.html` directly in a browser, or host the `multiview/` folder on any static server (e.g. Forgejo
Pages / nginx) — it's plain HTML/CSS/JS with no build step and no dependencies.

## What it shows

- **Overview** — the five events side by side (volume, teams, signatures, 4B coverage), the local-4B-vs-cloud
  agreement, the cross-event recurrence (same archetypes + tradecraft every event), the inv5 detection timeline
  (C2s confirmed as the window unfolds), and the cost model.
- **Per event** — the connection graph (`viz_netflow.py`), the behaviour-fingerprint scatter (`viz_flows.py`),
  and the headline counts (C2 / scan / flood / scoring, signatures, 4B-vs-cloud AUC).

The headline numbers are embedded inline in `index.html`; the per-event graphs/scatters load from `data/`.

## Data layout (`data/<event>/`)

`<event>` ∈ `quals`, `invitationals2`, `invitationals3`, `invitationals4`, `inv5`.

| file | what it is | produced by |
|---|---|---|
| `netmap.json` | hosts + roles (team / red / c2 / scoring) + who-talked-to-whom + tradecraft evidence | `netmap.py` |
| `flow_profiles.jsonl` | one behavioural profile per source (fan-out, beacon periodicity, egress, conn-state mix) + a label | `flow_profile.py` |
| `beacon.txt` | C2-beacon detection summary (by destination role) + the jitter-evasion sweep | `beacon.py --eval` |
| `netflow.html` | self-contained connection-graph visual | `viz_netflow.py` |
| `flows.html` | self-contained behaviour-scatter visual + per-host table | `viz_flows.py` |
| `verdicts_4b.jsonl` | local 4B `P(malicious)` per signature (the n≥10 set) — `{sig, p}` | `day_classify.py` |
| `flash_preds.jsonl` | cloud DeepSeek-Flash silver label per signature — `{signature, p}` | `cloud_adjudicate.py` |

Top-level: `cross_event.json` (recurrence analysis, `cross_event.py`), `cloud_vs_4b.json` (per-event
4B-vs-cloud agreement/AUC), and `inv5/timeline.json` (threats confirmable over the 8-hour window).

## Note on the raw data

The **raw** Zeek output (conn.log.gz / events.jsonl.gz, millions of rows) stays on the Mac cluster — it is not
human-legible and not needed here. This folder holds the **derived, legible layer**: everything a person (or a
reviewer) needs to understand what the pipeline saw and decided, without re-running anything.

## Regenerating

Per event (on the cluster): `flow_profile.py`, `netmap.py`, `beacon.py --eval`, `day_classify.py`,
`cloud_adjudicate.py`, then `viz_netflow.py` / `viz_flows.py`. Cross-event: `cross_event.py` over the event dirs.
