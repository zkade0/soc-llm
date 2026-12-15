#!/usr/bin/env python3
"""Day-level context for the model (runs after ingest, before day_classify.py --context): what each host did over the
whole day, which the per-event text can't show. Writes OUT/context.json:
  hosts[ip]  = {scanner: windows with a port-scan/host-sweep, alerts_src / alerts_dst: {category: n} of Suricata alerts
                (attack categories only; ET INFO-type categories counted separately), beacons: [[dst, port, interval_s, n]],
                beacon_targets: sources beaconing to it, long: [[dst, port, seconds]]}
Beacon = beacon.py: >= 20 connections src->dst:port over >= 20 min with a regular gap, or (V7) a steady rate despite
jitter to a non-public destination; the 5th field says which ("regular" / "steady-rate"). Long session = one 5-tuple whose Zeek records (split across pcap files) add up to >= 10 min.
  context.py --out ~/wrccdc/invitationals5"""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import argparse, collections, glob, gzip, json, os
from beacon import beacon_to

INFO_CATEGORIES = {"Not Suspicious Traffic", "Misc activity", "Generic Protocol Command Decode",
                   "Device Retrieving External IP Address Detected", "Unknown Traffic"}  # NOT "Potentially Bad Traffic": HTTP POST on 443 (C2) lives there
a = argparse.ArgumentParser()
a.add_argument("--out", required=True)
args = a.parse_args()
out = os.path.expanduser(args.out)
H = collections.defaultdict(lambda: {"scanner": 0, "alerts_src": collections.Counter(), "alerts_dst": collections.Counter(),
                                     "info_alerts": 0, "beacons": [], "beacon_targets": 0, "long": []})
for f in glob.glob(os.path.join(out, "events", "*.jsonl.gz")):
    for l in gzip.open(f, "rt"):
        e = json.loads(l)
        if e["type"] == "CONN" and json.loads(e["sig"])[1] != "normal":
            H[e["src"]]["scanner"] += 1
        elif e["type"] == "ALERT":
            cat = e["text"].split('category="', 1)[1].split('"', 1)[0]
            if cat in INFO_CATEGORIES:
                H[e["src"]]["info_alerts"] += 1
            else:
                H[e["src"]]["alerts_src"][cat] += 1
                if e["dst"]:
                    H[e["dst"]]["alerts_dst"][cat] += 1
times = collections.defaultdict(list)  # (src, dst, port) -> connection start times, whole day
dur = collections.defaultdict(float)   # 5-tuple -> summed duration across files
for f in glob.glob(os.path.join(out, "zeek", "*", "conn.log.gz")):
    for l in gzip.open(f, "rt"):
        if not l.startswith("{"):
            continue
        r = json.loads(l)
        k = (r.get("id.orig_h"), r.get("id.resp_h"), r.get("id.resp_p"))
        times[k].append(r["ts"])
        dur[k + (r.get("id.orig_p"),)] += r.get("duration") or 0
for (s, d, p), ts in times.items():
    ts.sort()
    b = beacon_to(ts, d)
    if b:
        H[s]["beacons"].append([d, p, round(b[1]), len(ts), b[0]]); H[d]["beacon_targets"] += 1
for (s, d, p, sp), secs in dur.items():
    if secs >= 600:
        H[s]["long"].append([d, p, round(secs)])
for h in H.values():
    h["beacons"].sort(key=lambda b: -b[3]); h["long"].sort(key=lambda x: -x[2])
json.dump({"hosts": H}, open(os.path.join(out, "context.json"), "w"))
print(f"{len(H)} hosts; scanners {sum(h['scanner'] > 0 for h in H.values())}, with attack alerts "
      f"{sum(bool(h['alerts_src']) for h in H.values())}, beaconing {sum(bool(h['beacons']) for h in H.values())}, "
      f"beacon targets {sum(h['beacon_targets'] > 0 for h in H.values())}, long sessions {sum(bool(h['long']) for h in H.values())}")
