#!/usr/bin/env python3
"""Entity behavioral profiler (LLM-free): instead of per-pcap one-off events, summarise each SOURCE over the whole
window from Zeek conn.log flows -- fan-out, periodicity, volume/byte-ratio, connection-state mix, port spread --
giving ONE rich profile per source (hundreds of units vs ~70k signatures) for an LLM to triage, plus a one-line
behavioural label. Reads conn.log.gz (the retained flow data; raw pcaps not needed). See docs/COST.md for why
fewer+richer units matter, and [[soc-llm-refine-detection]] for the hybrid (attach content highlights) plan.

  ./flow_profile.py <dir with */conn.log.gz> [--min-flows 20] [--out profiles.jsonl] [--top 30]
"""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import array, glob, gzip, json, os, sys, argparse, collections, re, statistics
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from beacon import beacon  # whole-window periodicity detector

EST = {"SF", "S1", "RSTR", "RSTO"}
FAIL = {"S0", "REJ", "RSTOS0", "RSTRH", "SH", "SHR"}


def team(h):
    m = re.match(r'10\.100\.(\d+)\.', h or '')
    return int(m.group(1)) if m and 101 <= int(m.group(1)) <= 199 else None


def label(p):  # coarse behavioural bucket from the profile alone (an LLM reasons over the full profile; this just buckets)
    if p["fail_frac"] >= 0.6 and (p["ports"] > 50 or p["dsts"] > 50):
        return "scan?"                 # failure-dominated with broad host/port fan-out
    if p["egress_MB"] >= 10 and p["out_in_ratio"] >= 3 and p["est_frac"] < 0.3:
        return "flood/DoS?"            # heavy egress but connections don't complete (e.g. 10.1.3.x: 100% failed, 71GB out)
    if p["egress_MB"] >= 10 and p["out_in_ratio"] >= 3 and p["est_frac"] >= 0.5:
        return "exfil?"                # heavy egress over ESTABLISHED sessions -- real data leaving
    if p["teams"] >= 10 and p["est_frac"] >= 0.5 and p["ports"] <= 15:
        return "scoring-engine?"       # established service checks across many teams on few ports
    if p["beacon_series"] >= 1 and p["est_frac"] >= 0.5 and p["dsts"] <= 20 and p["teams"] <= 3:
        return "beacon/C2?"            # periodic + established AND concentrated (few dsts/teams) -- not a monitor fanning to everyone
    return "normal"


def new_agg():
    return {"flows": 0, "dst": set(), "teams": set(), "ports": set(), "st": collections.Counter(), "ob": 0, "rb": 0,
            "dur": array.array("d"), "series": collections.defaultdict(lambda: array.array("d"))}  # compact: inv3 has 77M flows


def add(d, r):
    """Fold one conn.log record into a source's aggregate."""
    d["flows"] += 1; dst = r.get("id.resp_h"); p = r.get("id.resp_p")
    d["dst"].add(dst); t = team(dst)
    if t:
        d["teams"].add(t)
    if p is not None:
        d["ports"].add(p)
    d["st"][r.get("conn_state")] += 1
    d["ob"] += r.get("orig_bytes") or 0; d["rb"] += r.get("resp_bytes") or 0
    if r.get("duration"):
        d["dur"].append(r["duration"])
    if r.get("ts") is not None:
        d["series"][(dst, p)].append(r["ts"])


def profile(s, d):
    """Profile + behavioural label of one source's aggregate (used by main and by plant.py)."""
    tot = sum(d["st"].values())
    estf = sum(d["st"][k] for k in EST) / tot if tot else 0
    failf = sum(d["st"][k] for k in FAIL) / tot if tot else 0
    beacons = 0  # count this source's (dst,port) series that beacon; cap work at the 60 longest
    for k, ts in sorted(d["series"].items(), key=lambda kv: -len(kv[1]))[:60]:
        ts = sorted(x for x in ts if x is not None)
        if len(ts) >= 20 and beacon(ts):
            beacons += 1
    p = {"src": s, "flows": d["flows"], "dsts": len(d["dst"]), "teams": len(d["teams"]), "ports": len(d["ports"]),
         "est_frac": round(estf, 2), "fail_frac": round(failf, 2), "beacon_series": beacons,
         "egress_MB": round(d["ob"] / 1e6, 1), "ingress_MB": round(d["rb"] / 1e6, 1),
         "out_in_ratio": round(d["ob"] / max(1, d["rb"]), 2),
         "med_dur_s": round(statistics.median(d["dur"]), 1) if d["dur"] else 0}
    p["behavior"] = label(p)
    return p


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("dir")
    ap.add_argument("--min-flows", type=int, default=20); ap.add_argument("--out"); ap.add_argument("--top", type=int, default=30)
    a = ap.parse_args()
    src = collections.defaultdict(new_agg)
    nfiles = 0
    for f in glob.glob(os.path.join(a.dir, "*", "conn.log.gz")):
        nfiles += 1
        for l in gzip.open(f, "rt"):
            if not l.startswith("{"):
                continue
            r = json.loads(l); s = r.get("id.orig_h")
            if s:
                add(src[s], r)
    profs = [profile(s, d) for s, d in src.items() if d["flows"] >= a.min_flows]
    profs.sort(key=lambda p: -p["flows"])
    out = a.out or os.path.join(a.dir, "flow_profiles.jsonl")
    with open(out, "w") as fo:
        for p in profs:
            fo.write(json.dumps(p) + "\n")
    bc = collections.Counter(p["behavior"] for p in profs)
    print(f"{nfiles} conn.log files -> {len(src)} sources, {len(profs)} profiled (>= {a.min_flows} flows)")
    print(f"behaviour mix: {dict(bc)}")
    print(f"\ntop {a.top} sources by flow volume:")
    print(f"  {'src':<16}{'flows':>7}{'dsts':>6}{'teams':>6}{'ports':>7}{'est':>6}{'fail':>6}{'beac':>5}{'egMB':>8}{'o/i':>7}  behaviour")
    for p in profs[:a.top]:
        print(f"  {p['src']:<16}{p['flows']:>7}{p['dsts']:>6}{p['teams']:>6}{p['ports']:>7}{p['est_frac']:>6}"
              f"{p['fail_frac']:>6}{p['beacon_series']:>5}{p['egress_MB']:>8}{p['out_in_ratio']:>7}  {p['behavior']}")
    print(f"\nwrote {out}")


if __name__ == "__main__":
    sys.exit(main())
