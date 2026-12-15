#!/usr/bin/env python3
"""Measure S2 signature coarsening (V8-PLAN.md S2, events_lib.coarsen) on an event's existing events, before vs after.
Criteria: distinct signatures drop to tens of thousands; the share of events covered by a classified signature
(>= --min-events, day_classify.py's filter) rises toward > 90 %; no known actor is lost (a netmap red / C2 host, or
any coarsened enumerator, whose events were covered before must still be covered after).

  ./s2.py datasets/quals [datasets/invitationals3 ...] [--min-events 10]"""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import argparse, collections, glob, gzip, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from events_lib import coarsen, enum_groups, src_ip


def records(d):
    fs = sorted(glob.glob(os.path.join(d, "events", "*.jsonl.gz"))) or [os.path.join(d, "events.jsonl.gz")]
    for f in fs:
        for l in gzip.open(f, "rt"):
            r = json.loads(l)
            yield json.loads(r["sig"]), r.get("src") or ""


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("dirs", nargs="+"); ap.add_argument("--min-events", type=int, default=10)
    a = ap.parse_args()
    print(f"{'event':<16}{'sigs before':>13}{'after':>10}{'classified':>12}{'after':>9}{'coverage':>10}{'after':>8}"
          f"{'groups':>8}  known actors covered before -> after (lost)")
    for d in a.dirs:
        G = enum_groups(records(d))
        before, after = collections.Counter(), collections.Counter()
        by_src = collections.defaultdict(lambda: [collections.Counter(), collections.Counter()])  # src -> [before, after]
        for sig, src in records(d):
            k0 = json.dumps(sig); k1 = json.dumps(coarsen(sig, src, G))
            before[k0] += 1; after[k1] += 1
            s = by_src[src_ip(src)]; s[0][k0] += 1; s[1][k1] += 1
        n = sum(before.values())
        cls = lambda c: {k for k, v in c.items() if v >= a.min_events}
        cb, ca = cls(before), cls(after)
        cov = lambda c, keep: sum(v for k, v in c.items() if k in keep) / max(1, sum(c.values()))
        nm = os.path.join(d, "netmap.json")
        role = {x[0]: x[1] for x in json.load(open(nm))["nodes"]} if os.path.exists(nm) else {}
        actors = {h for h, r in role.items() if r in ("red", "c2", "red-rotating")} | {g[0] for g in G}
        lost, kb, ka = [], 0, 0
        for h in sorted(actors):
            if h not in by_src:
                continue
            b, a_ = cov(by_src[h][0], cb), cov(by_src[h][1], ca)
            kb += b > 0; ka += a_ > 0
            if b > 0 and a_ == 0:
                lost.append(h)
        print(f"{os.path.basename(d.rstrip('/')):<16}{len(before):>13,}{len(after):>10,}{len(cb):>12,}{len(ca):>9,}"
              f"{cov(before, cb):>10.1%}{cov(after, ca):>8.1%}{len(G):>8}  {kb} -> {ka}"
              + (f" (lost: {', '.join(lost)})" if lost else " (none lost)"))
        new = len(ca - cb)
        print(f"{'':<16}new classified signatures needing a 4B verdict: {new:,}; coarsened groups: "
              + "; ".join(f"{g[0]} {g[1]} {g[2][:28]!r}" for g in sorted(G, key=str)[:6]) + (" ..." if len(G) > 6 else ""))


if __name__ == "__main__":
    sys.exit(main())
