#!/bin/bash
# After an event is ingested on the cluster (./day.sh chain <event>), bring it to this laptop and analyse it:
#   pull conn.logs + events from the 3 Macs -> in parallel: local 4B (day_classify over the Macs' qclassd),
#   cloud silver labels (500 stratified, n>=10), LLM-free behaviour (netmap/flow_profile/beacon/viz) + volume/teams.
#   scripts/run_event.sh invitationals6            # writes datasets/<event>/ ; progress in datasets/<event>/run.log
# Needs: qclassd up on all 3 Macs bound to 0.0.0.0 (see CLAUDE.md), .env with OPENCODE_API_KEY for the cloud track,
# the laptop on the cluster LAN (HTTP to :8097) and Tailscale SSH to the Macs for the pull.
set -u
EV=${1:?usage: run_event.sh <event>}
MC=$(cd "$(dirname "$0")/.." && pwd)
D=$MC/datasets/$EV
MACS=${MACS_TS:-"mac1.local mac2.local mac3.local"}
URLS=${QCLASS_URLS:-"http://mac1.local:8097,http://mac2.local:8097,http://mac3.local:8097"}
SSHO="-o BatchMode=yes -o ConnectTimeout=15 -o StrictHostKeyChecking=accept-new"
mkdir -p "$D/zeek" "$D/events"; LOG=$D/run.log; : > "$LOG"
log(){ echo "[$(date +%H:%M:%S)] $*" >> "$LOG"; }
cd "$MC"

log "PULL start ($EV)"
for m in $MACS; do
  ssh $SSHO kaden@$m "cd ~/wrccdc/$EV/zeek && find . -name conn.log.gz -print0 | tar -cf - --null -T -" 2>>"$LOG" | tar -xf - -C "$D/zeek" 2>>"$LOG"
  ssh $SSHO kaden@$m "cd ~/wrccdc/$EV/events && tar -cf - *.jsonl.gz" 2>>"$LOG" | tar -xf - -C "$D/events" 2>>"$LOG"
  log "pulled $m: conn.logs=$(find "$D/zeek" -name conn.log.gz | wc -l | tr -d ' ') events=$(ls "$D"/events/*.jsonl.gz | wc -l | tr -d ' ')"
done
log "PULL done ($(du -sh "$D" | cut -f1))"

# track 1: local 4B over the 3 Macs (resumable; --timeout recovers from half-open sockets after network blips)
( python3 pipeline/day_classify.py --out "$D" --urls "$URLS" --menu D --min-events 10 --timeout 120 > "$D/classify.log" 2>&1 \
    && log "4B done" || log "4B FAIL (rerun the same command: verdicts are cached)" ) &

# track 2: cloud silver labels on the same n>=10 population the 4B scored
( python3 pipeline/build_signatures.py "$D" --out "$D/signatures_full.csv" >> "$LOG" 2>&1
  python3 - "$D/signatures_full.csv" "$D/signatures.csv" <<'PYEOF'
import csv, sys
r = csv.DictReader(open(sys.argv[1])); rows = [x for x in r if int(x["events"]) >= 10]
w = csv.DictWriter(open(sys.argv[2], "w", newline=""), fieldnames=r.fieldnames); w.writeheader(); w.writerows(rows)
PYEOF
  python3 models/cloud_adjudicate.py "$D" --sample 500 --timeout 180 > "$D/cloud.log" 2>&1 \
    && log "cloud done ($(wc -l < "$D/flash_preds.jsonl") preds)" || log "cloud FAIL (rerun: preds are cached)" ) &

# track 3: LLM-free behaviour + volume / live teams
( python3 pipeline/netmap.py --out "$D" > "$D/netmap.json" 2>>"$LOG" && log "netmap ok"
  python3 pipeline/flow_profile.py "$D/zeek" --out "$D/flow_profiles.jsonl" --top 25 > "$D/flow_profile.txt" 2>>"$LOG" && log "flow_profile ok"
  python3 experiments/beacon.py --eval "$D/zeek" --netmap "$D/netmap.json" > "$D/beacon.txt" 2>>"$LOG" && log "beacon ok"
  python3 pipeline/viz_netflow.py "$D/zeek" --out "$D/netflow.html" --title "$EV netflow" >> "$LOG" 2>&1 && log "viz_netflow ok"
  python3 pipeline/viz_flows.py "$D/flow_profiles.jsonl" --out "$D/flows.html" --title "$EV flows" >> "$LOG" 2>&1 && log "viz_flows ok"
  python3 - "$D" <<'PYEOF' >> "$LOG" 2>&1 && log "volume+teams ok (check span_hours: bad timestamps can inflate it)"
import glob, gzip, json, re, sys, collections
D = sys.argv[1]; pat = re.compile(r'^10\.100\.(\d+)\.'); EST = {"SF", "S1", "RSTO", "RSTR"}
wire = flows = 0; served = collections.defaultdict(set); hours = collections.Counter()
for f in glob.glob(D + "/zeek/*/conn.log.gz"):
    for l in gzip.open(f, "rt"):
        if not l.startswith("{"): continue
        try: r = json.loads(l)
        except Exception: continue
        flows += 1
        ob, rb = r.get("orig_ip_bytes"), r.get("resp_ip_bytes")
        if ob is None and rb is None: ob, rb = r.get("orig_bytes"), r.get("resp_bytes")
        wire += (ob or 0) + (rb or 0)
        if r.get("ts") is not None: hours[int(r["ts"] // 3600)] += 1
        m = pat.match(r.get("id.resp_h") or "")
        if m and r.get("conn_state") in EST and (r.get("resp_bytes") or 0) > 0:
            served[int(m.group(1))].add(r["id.resp_h"])
# window = hours carrying >= 0.2% of flows (a handful of bad timestamps otherwise stretch it to days; see inv6)
live = [h for h in hours if hours[h] >= 0.002 * flows]; span = (max(live) - min(live) + 1) if live else 0
teams = sorted(n for n in served if 101 <= n <= 199)
out = {"wire_GB": round(wire / 1e9, 1), "flows": flows, "span_hours": span,
       "avg_rate_Mbps": round(wire * 8 / 1e6 / (span * 3600), 1) if span else None,
       "live_teams": len(teams), "hosts_serving": sum(len(served[n]) for n in teams)}
json.dump(out, open(D + "/volume.json", "w"), indent=1); print("volume:", out)
PYEOF
) &

wait
log "ALL DONE"
