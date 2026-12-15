#!/usr/bin/env python3
"""Pivot / lateral-movement detection (docs/PIVOT-PREREG.md). A per-event view no single event gives: a DEFENDED host
(zones.py) is reached by a hostile source, and afterwards starts connecting to other defended hosts it never talked to
before — especially on admin ports, especially into another unit (team). Labels by construction via planted chains.

  ./pivot.py scan datasets/<event>           # one pass over zeek/*/conn.log.gz -> datasets/v8/<event>/pivot_scan.json.gz
  ./pivot.py detect datasets/<event>         # real hosts: every defended host's pivot facts + flags (top list)
  ./pivot.py plant datasets/<event> [--seeds 10]   # planted chains into real hosts -> recall by variant + real flag rate
  ./pivot_plant.py --summary datasets/v8/<event> ... # pool plant results over events
Hostile sources (outside the defended zones): netmap.py's red / c2 nodes, sources with attack-tool user agents
(content_flags), and sources whose whole-day profile is failure-dominated scanning (flow_profile 'scan?')."""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import argparse, collections, glob, gzip, json, os, random, sys, time
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
import zones

ADMIN = {22, 23, 135, 139, 445, 3389, 5985, 5986, 5900, 1433, 3306, 5432, 389, 636, 88}  # remote admin / auth / DB
EST = {"SF", "S1", "RSTR", "RSTO"}
V8 = os.path.join(HERE, "datasets", "v8")


def hostile_sources(d):
    e = os.path.basename(os.path.normpath(d)); out = set()
    nm = json.load(open(os.path.join(d, "netmap.json")))
    out |= {n[0] for n in nm["nodes"] if n[1] in ("red", "c2") and zones.zone(n[0]) != "defended"}
    cfp = os.path.join(V8, e, "content_flags.json")
    if os.path.exists(cfp):
        out |= {s for s, c in json.load(open(cfp)).items() if c[0] > 0 and zones.zone(s) != "defended"}
    pp = os.path.join(d, "flow_profiles.jsonl")
    if os.path.exists(pp):
        out |= {json.loads(l)["src"] for l in open(pp) if json.loads(l)["behavior"] == "scan?" and zones.zone(json.loads(l)["src"]) != "defended"}
    return out


def scan(d, zeek=None, out_path=None):
    """inbound[dst] = {hostile src: first established ts}; internal[src][dst] = [first_ts, last_ts, n, est, ports]
    for defended -> defended; window = the event's hours with >= 0.2 % of flows.
    zeek/out_path: scan another directory's conn.logs (a Mac's share) into a partial file for `merge`."""
    t0 = time.time(); hostile = hostile_sources(d)
    inbound = collections.defaultdict(dict); internal = collections.defaultdict(dict); hours = collections.Counter()
    zc = {}
    zf = lambda h: zc[h] if h in zc else zc.setdefault(h, zones.zone(h))
    files = glob.glob(os.path.join(zeek or os.path.join(d, "zeek"), "*", "conn.log.gz")); n = 0
    for f in files:
        for l in gzip.open(f, "rt"):
            if not l.startswith("{"):
                continue
            r = json.loads(l); s, t, ts = r.get("id.orig_h"), r.get("id.resp_h"), r.get("ts")
            if not s or not t or ts is None:
                continue
            n += 1; hours[int(ts // 3600)] += 1
            if zf(t) != "defended":
                continue
            est = r.get("conn_state") in EST
            if zf(s) == "defended" and s != t:
                x = internal[s].get(t)
                if x is None:
                    internal[s][t] = [ts, ts, 1, int(est), [r.get("id.resp_p")]]
                else:
                    x[0] = min(x[0], ts); x[1] = max(x[1], ts); x[2] += 1; x[3] += est
                    if len(x[4]) < 20 and r.get("id.resp_p") not in x[4]:
                        x[4].append(r.get("id.resp_p"))
            elif s in hostile and est:
                if ts < inbound[t].get(s, float("inf")):
                    inbound[t][s] = ts
    e = os.path.basename(os.path.normpath(d))
    out = {"event": e, "hours": hours, "hostile": sorted(hostile), "inbound": inbound, "internal": internal,
           "flows": n, "files": len(files)}
    if out_path:
        json.dump(out, gzip.open(out_path, "wt"))
        print(f"{e}: partial {len(files)} conn.logs, {n:,} flows ({time.time() - t0:.0f} s) -> {out_path}", flush=True)
        return
    finish(out)
    print(f"{e}: {len(files)} conn.logs, {n:,} flows, {len(hostile)} hostile sources, {len(inbound)} defended hosts "
          f"reached by one, {len(internal)} defended hosts with internal connections, "
          f"{sum(len(v) for v in internal.values()):,} internal pairs ({time.time() - t0:.0f} s)")


def finish(out):
    hours = {int(k): v for k, v in out.pop("hours").items()}
    tot = sum(hours.values()); good = [h for h, c in hours.items() if c >= 0.002 * tot]
    out["window"] = [min(good) * 3600, (max(good) + 1) * 3600]
    os.makedirs(os.path.join(V8, out["event"]), exist_ok=True)
    json.dump(out, gzip.open(os.path.join(V8, out["event"], "pivot_scan.json.gz"), "wt"))


def merge(paths):
    """Combine the Macs' partial scans of one event."""
    parts = [json.load(gzip.open(p, "rt")) for p in paths]
    out = {"event": parts[0]["event"], "hours": collections.Counter(), "hostile": parts[0]["hostile"],
           "inbound": collections.defaultdict(dict), "internal": collections.defaultdict(dict),
           "flows": sum(p["flows"] for p in parts), "files": sum(p["files"] for p in parts)}
    for p in parts:
        out["hours"].update({int(k): v for k, v in p["hours"].items()})
        for t, srcs in p["inbound"].items():
            for s, ts in srcs.items():
                out["inbound"][t][s] = min(ts, out["inbound"][t].get(s, float("inf")))
        for s, dsts in p["internal"].items():
            for t, x in dsts.items():
                y = out["internal"][s].get(t)
                if y is None:
                    out["internal"][s][t] = x
                else:
                    out["internal"][s][t] = [min(x[0], y[0]), max(x[1], y[1]), x[2] + y[2], x[3] + y[3],
                                             (y[4] + [q for q in x[4] if q not in y[4]])[:20]]
    finish(out)
    print(f"{out['event']}: merged {len(parts)} partials, {out['files']} conn.logs, {out['flows']:,} flows, "
          f"{len(out['inbound'])} defended hosts reached by a hostile source, {len(out['internal'])} with internal "
          f"connections, {sum(len(v) for v in out['internal'].values()):,} internal pairs")


def load(d):
    e = os.path.basename(os.path.normpath(d))
    return json.load(gzip.open(os.path.join(V8, e, "pivot_scan.json.gz"), "rt"))


def facts(h, sc):
    """Pivot facts for defended host h. Before/after = relative to its first established contact from a hostile source."""
    hin = sc["inbound"].get(h, {})
    t_hit = min(hin.values()) if hin else None
    out = sc["internal"].get(h, {})
    adm = lambda ports: any(p in ADMIN for p in ports)
    after = {t: x for t, x in out.items() if t_hit is not None and x[0] > t_hit}
    new_adm_after = [t for t, x in after.items() if x[3] > 0 and adm(x[4])]
    cross = [t for t, x in out.items() if zones.unit(t) != zones.unit(h) and x[3] > 0]
    cross_adm = [t for t in cross if adm(out[t][4])]
    return {"host": h, "hit_by": sorted(hin, key=hin.get)[:3], "t_hit": t_hit, "internal_dsts": len(out),
            "internal_admin_dsts": sum(1 for x in out.values() if x[3] > 0 and adm(x[4])),
            "new_admin_dsts_after_hit": len(new_adm_after), "cross_unit_dsts": len(cross),
            "cross_unit_admin_dsts": len(cross_adm), "after_hit_sample": sorted(new_adm_after)[:5],
            "cross_sample": sorted(cross_adm or cross)[:5]}


def flag(f, k_after=2):
    """The pre-registered rule (PIVOT-PREREG): hostile contact then >= k new internal admin-port destinations after it,
    or any established admin connection into another unit."""
    reasons = []
    if f["t_hit"] is not None and f["new_admin_dsts_after_hit"] >= k_after:
        reasons.append(f"hit then {f['new_admin_dsts_after_hit']} new internal admin destinations")
    if f["cross_unit_admin_dsts"] >= 1:
        reasons.append(f"{f['cross_unit_admin_dsts']} admin connections into other units")
    return reasons


def detect(d):
    sc = load(d)
    hosts = set(sc["internal"]) | set(sc["inbound"])
    F = [facts(h, sc) for h in hosts]
    fl = [(f, flag(f)) for f in F]
    hit = sum(f["t_hit"] is not None for f in F)
    print(f"== {sc['event']}: {len(F)} defended hosts ({hit} reached by a hostile source) ==")
    print(f"  flagged: {sum(bool(r) for _, r in fl)} | by 'hit then new admin dsts': "
          f"{sum(any('hit then' in x for x in r) for _, r in fl)} | by cross-unit admin: "
          f"{sum(any('other units' in x for x in r) for _, r in fl)}")
    print(f"  cross-unit traffic at all: {sum(f['cross_unit_dsts'] > 0 for f in F)} hosts; internal admin fan-out >= 5: "
          f"{sum(f['internal_admin_dsts'] >= 5 for f in F)} hosts")
    for f, r in sorted(fl, key=lambda x: -(x[0]["new_admin_dsts_after_hit"] + 3 * x[0]["cross_unit_admin_dsts"]))[:15]:
        if r:
            print(f"  {f['host']:<16} {'; '.join(r):<60} hit by {','.join(f['hit_by'][:2]) or '-':<30} "
                  f"e.g. {','.join(f['after_hit_sample'][:3] or f['cross_sample'][:3])}")
    json.dump([dict(f, flags=r) for f, r in fl], open(os.path.join(V8, sc["event"], "pivot_hosts.json"), "w"))


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("mode", choices=["scan", "detect", "plant", "merge"])
    ap.add_argument("dir", nargs="+"); ap.add_argument("--seeds", type=int, default=10)
    ap.add_argument("--zeek"); ap.add_argument("--out")
    a = ap.parse_args()
    if a.mode == "merge":
        return merge(a.dir)
    a.dir = a.dir[0]
    if a.mode == "scan":
        return scan(a.dir, a.zeek, a.out)
    if a.mode == "detect":
        return detect(a.dir)
    import pivot_plant
    return pivot_plant.run(a.dir, a.seeds)


if __name__ == "__main__":
    sys.exit(main())
