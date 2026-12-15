#!/usr/bin/env python3
"""Step 0 of run-day.sh (V7-PLAN.md G1/G3): list an event's pcaps, keep one copy of each capture, group short files
into units, split them across workers, then probe midday units to find the team networks.
  plan_day.py --event invitationals6 --out ~/wrccdc/invitationals6 [--source URL-or-dir] [--workers 4]
Writes OUT/units-<i>.txt (day_ingest.py --files) and OUT/comp.json (detect_net.py output + date, source, units).
File choice: archives may list each capture twice (raw rotation names like x.pcap99 and renamed copies with a date);
names are reduced to a pattern (digit runs -> N) and the most common pattern with a YYYY-MM-DD date wins.
Units: ceil(files / 700) consecutive files each, so a day is ~700 units whatever the rotation size (Inv5: 1 file per
unit, Quals: 9). Assumes name order = time order within the chosen pattern."""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import argparse, datetime, json, math, os, re, subprocess, sys
from detect_net import conn_rows, detect
from pcapjoin import join_pcaps

def choose(names):
    pcaps = [n for n in names if re.search(r"\.pcap(\d*|\.gz)$", n)]
    pat = lambda n: re.sub(r"\d+", "N", n)
    groups = {}
    for n in pcaps:
        groups.setdefault(pat(n), []).append(n)
    dated = [g for g in groups.values() if re.search(r"\d{4}-\d\d-\d\d", g[0])]
    best = max(dated or groups.values(), key=len)
    return sorted(best)


if sys.argv[1:] == ["--self-check"]:
    raw = [f"wrccdc-inv6-2026.pcap{i}" for i in range(5)] + [f"wrccdc-inv6.2026-01-24.{1000 + i}0000.pcap" for i in range(5)]
    assert choose(raw + ["fix.sh", "wrccdc-quals-2026.pcap"]) == sorted(raw[5:])
    assert choose(["a.2026-02-07.0843.pcap.gz", "a.2026-02-07.0844.pcap.gz"]) == ["a.2026-02-07.0843.pcap.gz", "a.2026-02-07.0844.pcap.gz"]
    inv3 = [f"wrccdc-inv2-2025-1102.pcap{i}" for i in range(9)] + [f"wrccdc-inv3.2025-11-15.{1000 + i}.pcap" for i in range(8)]
    assert choose(inv3) == sorted(inv3[9:])
    sys.exit(print("self-check ok"))

a = argparse.ArgumentParser()
a.add_argument("--event", required=True)
a.add_argument("--out", required=True)
a.add_argument("--source")
a.add_argument("--workers", type=int, default=4)
a.add_argument("--target-units", type=int, default=700)
a.add_argument("--probe", type=int, default=3, help="midday units to run Zeek on for detect_net")
args = a.parse_args()
out = os.path.expanduser(args.out); os.makedirs(out, exist_ok=True)
src = (args.source or f"https://archive.wrccdc.org/pcaps/2026/{args.event}").rstrip("/")
local = os.path.isdir(os.path.expanduser(src))


names = os.listdir(os.path.expanduser(src)) if local else \
    re.findall(r'href="([^"?/]+)"', subprocess.run(["curl", "-fsSL", "-m", "120", src + "/"], capture_output=True,
                                                    text=True, check=True).stdout)  # the archive 403s urllib's agent
files = choose(names)
if not files:
    sys.exit(f"no pcaps found at {src}")
k = math.ceil(len(files) / args.target_units)
units = [files[i:i + k] for i in range(0, len(files), k)]
for w in range(args.workers):  # interleaved, so every worker moves through the day at the same pace
    with open(os.path.join(out, f"units-{w}.txt"), "w") as fo:
        fo.writelines(" ".join(u) + "\n" for u in units[w::args.workers])
print(f"{args.event}: {len(names)} names listed, {len(files)} pcaps kept ({files[0]} .. {files[-1]}), "
      f"{len(units)} units of {k}", flush=True)

# probe: the middle units through Zeek (conn.log is all detect_net needs)
pdir = os.path.join(out, "probe"); os.makedirs(pdir, exist_ok=True)
mid = len(units) // 2
dirs = []
for u in units[mid:mid + args.probe]:
    zd = os.path.join(pdir, u[0]); dirs.append(zd)
    if os.path.exists(os.path.join(zd, "conn.log")):
        continue
    os.makedirs(zd, exist_ok=True)
    got = [os.path.join(os.path.expanduser(src), f) if local else os.path.join(pdir, "dl-" + f) for f in u]
    for f, g in zip(u, got):
        if not local:
            subprocess.run(["curl", "-fsSL", "--retry", "3", "-o", g, f"{src}/{f}"], check=True)
    join_pcaps(got, zd + ".pcap")
    with open(zd + ".pcap", "rb") as fi:
        subprocess.run(["zeek", "-C", "-r", "-", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "ingest.zeek")],
                       stdin=fi, cwd=zd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    os.remove(zd + ".pcap")
    for g in got if not local else []:
        os.remove(g)
rows = [r for d in dirs for r in conn_rows(d)]
comp = detect(rows)
ts = [r["ts"] for r in rows if "ts" in r]
comp.update(event=args.event, source=src, pcaps=len(files), units=len(units), files_per_unit=k,
            date=datetime.datetime.fromtimestamp(min(ts), datetime.timezone.utc).strftime("%Y-%m-%d") if ts else None,
            probe_conns=len(rows))
ok = comp.get("team_octet") == 3 and comp.get("team_net")
json.dump(comp, open(os.path.join(out, "comp.json" if ok else "comp-failed.json"), "w"), indent=1)  # run-day.sh reuses comp.json
print(f"comp.json: {len(comp['team_nets'])} team /24s, team octet {comp.get('team_octet')}, team net {comp.get('team_net')}, "
      f"date {comp['date']}, from {len(rows)} probe connections", flush=True)
if not ok:
    sys.exit("team networks not found as <a>.<b>.<team>.0/24 in one /16: the rest of the pipeline assumes that; "
             "see comp-failed.json; write comp.json by hand (team_net, teams, date) and rerun run-day.sh")
