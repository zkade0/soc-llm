#!/usr/bin/env python3
"""W1 (docs/W1-PREREG.md) step 1: hourly host profiles for the hours that hold the 300 test plants. Read-only on
conn.logs; writes only V8DIR/w1_hours.json.

For each of the teacher-judged seed-200 plants (teacher_plants_fresh2.jsonl) its busiest hour is found from its saved
flows (plant.py --save-flows); every source with >= 5 flows in those hours gets a flow_profile over that hour; each
plant gets its own profile in its busiest hour (hidden plants: merged into their host's real hour, which they replace).

  ./w1_build.py DATADIR V8DIR [TAG]   e.g. datasets/invitationals5 datasets/v8/invitationals5
TAG (default _fresh2 = W1) picks the plant set: teacher_plants<TAG>.jsonl + plant_flows<TAG>.jsonl -> w1_hours.json
for W1, w1_hours<TAG>.json otherwise (W2: _fresh3, docs/W2-PREREG.md)."""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import collections, glob, gzip, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import flow_profile as fp
from plant import conn, merged


def hours_file(tag):
    return "w1_hours.json" if tag == "_fresh2" else f"w1_hours{tag}.json"


def main():
    data, v8 = sys.argv[1], sys.argv[2]
    tag = sys.argv[3] if len(sys.argv) > 3 else "_fresh2"
    tp = [json.loads(l) for l in open(os.path.join(v8, f"teacher_plants{tag}.jsonl"))]
    want = {x["plant"] for x in tp}
    flows = {}
    for l in open(os.path.join(v8, f"plant_flows{tag}.jsonl")):
        x = json.loads(l)
        if x["i"] in want:
            flows[x["i"]] = (x["src"], x["flows"])
    assert set(flows) == want, f"missing flows for {len(want - set(flows))} plants"
    peak = {}
    for i, (src, fl) in flows.items():
        peak[i] = collections.Counter(int(f[0] // 3600) for f in fl).most_common(1)[0][0]
    hours = set(peak.values())
    agg = collections.defaultdict(fp.new_agg)  # (hour, src) -> aggregate, only for the needed hours
    n = 0
    for f in glob.glob(os.path.join(data, "zeek", "*", "conn.log.gz")):
        for l in gzip.open(f, "rt"):
            if l.startswith("{"):
                r = json.loads(l)
                if r.get("ts") and r.get("id.orig_h"):
                    h = int(r["ts"] // 3600)
                    if h in hours:
                        fp.add(agg[(h, r["id.orig_h"])], r); n += 1
    out = {"hours": collections.defaultdict(list), "plants": []}
    for (h, s), d in agg.items():
        if d["flows"] >= 5:
            out["hours"][str(h)].append(fp.profile(s, d))
    for i, (src, fl) in sorted(flows.items()):
        h = peak[i]
        recs = [conn(*row[:1], src, row[1], row[2], row[4], row[5], row[6], row[7], row[3]) for row in fl
                if int(row[0] // 3600) == h]
        base = agg.get((h, src)) or fp.new_agg()  # fresh plants have no real traffic; hidden ones merge into theirs
        out["plants"].append({"i": i, "hour": h, "hidden": (h, src) in agg, "profile": fp.profile(src, merged(base, recs))})
    json.dump(out, open(os.path.join(v8, hours_file(tag)), "w"))
    print(f"{os.path.basename(data.rstrip('/'))}: {len(hours)} hours, {n:,} flows, "
          f"{sum(map(len, out['hours'].values())):,} host-hours, {len(out['plants'])} plants")


if __name__ == "__main__":
    sys.exit(main())
