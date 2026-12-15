# Competition network map viewer

Static, dependency-free viewer for `netmap.py` output: one map per competition day, every host with an evidence-based
role (team host, red team, C2 / payload server, scoring engine, Internet), and who talked to whom.

## Run it

```sh
python3 -m http.server -d viewer 8000     # then open http://localhost:8000  (any static web server works)
```

Opening `index.html` straight from disk also works, but browsers block `fetch()` on `file://`, so the event list stays
empty; use **Open a netmap file…** (or drag a `.json` onto the page) instead.
Deep link to an event with `#<id>`, e.g. `http://localhost:8000/#invitationals5`.

## Add an event

Run the normal day pipeline on the new pcaps (`day_ingest.py`, then `context.py` for beacon evidence), then:

```sh
python3 netmap.py --out ~/wrccdc/<event> --name "WRCCDC 2026 Quals" --date 2026-01-31 --viewer viewer
```

This writes `viewer/data/<event>.json` and adds it to `viewer/events.json`. If the event uses a different addressing
plan, pass `--team-net` (team number = third octet) and `--internal` (other team-side networks).

## Files

| file | what |
|---|---|
| `index.html` | page shell |
| `netmap.css` | styles; light and dark themes via CSS variables |
| `netmap.js` | drawing (canvas), interaction, loading |
| `events.json` | list of events: `[{id, name, date, file}]` |
| `data/<id>.json` | one event, format 1: `{format, meta, nodes: [[id, role, team, ips, conns, teams_reached, evidence, services]], edges: [[src, dst, conns, bytes]]}` |

Fonts load from Google Fonts when online and fall back to system fonts offline; nothing else is fetched from outside.
