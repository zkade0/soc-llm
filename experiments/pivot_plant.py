#!/usr/bin/env python3
"""Planted pivot chains (docs/PIVOT-PREREG.md), labels known by construction. Each plant takes a REAL defended host
whose own day looks normal, and adds:
  entry   known  = one of the event's hostile sources makes an established connection to it at t0
          unseen = no inbound trace (phishing, stolen credentials): only the lateral part is visible
  pivot   after a delay (2 min / 30 min / 3 h, seeded) it opens established admin-port connections (445 / 3389 / 5985 /
          22) to k = 1 / 3 / 10 defended hosts it never contacted before — scope same unit (team) or another unit
Detected = pivot.flag() fires on the host's facts with the plant merged. Real defended hosts give the flag rate
(an upper bound on false positives: the real day contains real red activity too)."""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import collections, copy, json, os, random, sys
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
import pivot, zones

ENTRY = ("known", "unseen"); SCOPE = ("same-unit", "cross-unit"); K = (1, 3, 10)
PORTS = (445, 3389, 5985, 22); DELAY = (120, 1800, 10800)


def run(d, seeds):
    sc = pivot.load(d); e = sc["event"]
    prof = {json.loads(l)["src"]: json.loads(l) for l in open(os.path.join(d, "flow_profiles.jsonl"))}
    defended = sorted({h for h in set(sc["internal"]) | set(sc["inbound"]) | set(prof) if zones.zone(h) == "defended"})
    by_unit = collections.defaultdict(list)
    for h in defended:
        by_unit[zones.unit(h)].append(h)
    cand = [h for h in defended if prof.get(h, {}).get("behavior") == "normal"]  # an ordinary host gets compromised
    hostile = sc["hostile"]; w0, w1 = sc["window"]
    res = []
    for seed in range(seeds):
        for entry in ENTRY:
            for scope in SCOPE:
                for k in K:
                    rnd = random.Random(f"pivot/{e}/{seed}/{entry}/{scope}/{k}")
                    h = rnd.choice(cand); u = zones.unit(h)
                    seen = set(sc["internal"].get(h, {}))
                    pool = [x for x in (by_unit[u] if scope == "same-unit" else
                                        [y for uu, hs in by_unit.items() if uu != u for y in hs]) if x != h and x not in seen]
                    if len(pool) < k:
                        continue
                    s2 = {"inbound": {h: dict(sc["inbound"].get(h, {}))}, "internal": {h: copy.deepcopy(sc["internal"].get(h, {}))}}
                    t0 = rnd.uniform(w0 + 3600, w1 - 4 * 3600)
                    if entry == "known":
                        src = rnd.choice(hostile)
                        s2["inbound"][h][src] = min(s2["inbound"][h].get(src, float("inf")), t0)
                    t = t0 + rnd.choice(DELAY)
                    for tgt in rnd.sample(pool, k):
                        port = rnd.choice(PORTS); t += rnd.uniform(5, 600)
                        s2["internal"][h][tgt] = [t, t + rnd.uniform(1, 300), rnd.randint(1, 20), 1, [port]]
                    f = pivot.facts(h, s2)
                    res.append({"seed": seed, "entry": entry, "scope": scope, "k": k, "host": h,
                                "flags": pivot.flag(f), "real_hit_before": bool(sc["inbound"].get(h))})
    # real hosts, no plant
    real = [pivot.facts(h, sc) for h in defended]
    rate = sum(bool(pivot.flag(f)) for f in real) / max(1, len(real))
    out = {"event": e, "plants": res, "real_hosts": len(real), "real_flagged": sum(bool(pivot.flag(f)) for f in real)}
    json.dump(out, open(os.path.join(pivot.V8, e, "pivot_plant_results.json"), "w"))
    report(out)


def report(out):
    res = out["plants"]
    print(f"== {out['event']}: {len(res)} planted pivot chains ==")
    print(f"  {'entry':<8}{'scope':<12}" + "".join(f"{'k=' + str(k):>8}" for k in K) + f"{'all':>8}")
    for entry in ENTRY:
        for scope in SCOPE:
            cells = [[r for r in res if r["entry"] == entry and r["scope"] == scope and r["k"] == k] for k in K]
            allc = [r for c in cells for r in c]
            cell = lambda c: f"{sum(bool(r['flags']) for r in c)}/{len(c)}" if c else "n/a"
            print(f"  {entry:<8}{scope:<12}" + "".join(f"{cell(c):>8}" for c in cells)
                  + f"{sum(bool(r['flags']) for r in allc) / max(1, len(allc)):>8.0%}")
    print(f"  overall recall {sum(bool(r['flags']) for r in res) / max(1, len(res)):.0%} | real defended hosts flagged: "
          f"{out['real_flagged']} of {out['real_hosts']} ({out['real_flagged'] / max(1, out['real_hosts']):.1%})")


def summary(dirs):
    from plant import cluster_ci
    from stats_ci import fmt
    outs = [json.load(open(os.path.join(x, "pivot_plant_results.json"))) for x in dirs]
    for o in outs:
        report(o)
    print("\n== pooled (event-cluster bootstrap) ==")
    for entry in ENTRY:
        for scope in SCOPE:
            per = [[int(bool(r["flags"])) for r in o["plants"] if r["entry"] == entry and r["scope"] == scope] for o in outs]
            print(f"  {entry:<8}{scope:<12} recall {fmt(cluster_ci(per))}")
    per = [[int(bool(r["flags"])) for r in o["plants"]] for o in outs]
    print(f"  all                  recall {fmt(cluster_ci(per))}")
    rr = [[1] * o["real_flagged"] + [0] * (o["real_hosts"] - o["real_flagged"]) for o in outs]
    print(f"  real defended hosts flagged {fmt(cluster_ci(rr))}")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--summary"]:
        summary(sys.argv[2:])
    else:
        run(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 10)
