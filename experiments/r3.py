#!/usr/bin/env python3
"""Unsupervised baseline: learn "normal" with no labels at all (V8-PLAN.md R3), evaluated on R4's planted attacks.
Stdlib only. Read-only on every input; writes only under datasets/v8/.

Unit: one behavioural profile per source host over the whole day (flow_profile.py, recomputed from conn.logs with
the same code R4 used, cached in datasets/v8/<event>/bg_profiles.jsonl). Features (11): log flows, destinations,
teams, ports, egress MB, ingress MB, out/in ratio and median duration; failed / established fractions; beacon series.
Scorers (both fixed before looking at any plant; neither sees a label):
  rz      robust z: per feature (x - median) / (1.4826 MAD), median and MAD from hosts of the same netmap role
          (team vs everything else); score = root-mean-square z
  iforest isolation forest (Liu et al. 2008): 200 trees, 256-point subsamples, score 2^(-E[h]/c(256))
Evaluation, base-rate honest: an analyst reviews a fixed number of hosts per day. Each event's budget N = the number
of background hosts the existing behaviour rules already alarm on (scan?, flood/DoS?, exfil?, beacon/C2?), so the
comparison with the rules is at equal alarm volume. A planted attack counts as caught if its profile ranks within
the top N of that day's hosts (a hidden plant replaces its host's real profile). Recall CIs: event-level bootstrap.

  ./r3.py [--base datasets] [--events quals invitationals2 ...]"""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import argparse, collections, json, math, os, random, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import flow_profile as fp
from plant import EXPECT, PLACEMENTS, cluster_ci, load_background
from stats_ci import fmt

EVENTS = ["quals", "invitationals2", "invitationals3", "invitationals4", "invitationals5", "invitationals6"]
ALARM = {"scan?", "flood/DoS?", "exfil?", "beacon/C2?"}  # scoring-engine? is a benign label, not an alarm
LOGF = ("flows", "dsts", "teams", "ports", "egress_MB", "ingress_MB", "out_in_ratio", "med_dur_s")
RAWF = ("fail_frac", "est_frac", "beacon_series")


def vec(p):
    return [math.log1p(max(0.0, p[k])) for k in LOGF] + [float(p[k]) for k in RAWF]


def bg_profiles(base, e, v8):
    """Background profiles of one event, recomputed with the R4 code (cached under datasets/v8/<event>/)."""
    cache = os.path.join(v8, e, "bg_profiles.jsonl")
    if os.path.exists(cache):
        return [json.loads(l) for l in open(cache)]
    src, _, _ = load_background(os.path.join(base, e))
    profs = [fp.profile(s, d) for s, d in src.items() if d["flows"] >= 20]
    os.makedirs(os.path.dirname(cache), exist_ok=True)
    with open(cache + ".part", "w") as f:
        f.writelines(json.dumps(p) + "\n" for p in profs)
    os.rename(cache + ".part", cache)
    return profs


class RobustZ:
    def __init__(self, X, groups):
        self.stats = {}
        for g in set(groups):
            cols = list(zip(*[x for x, gg in zip(X, groups) if gg == g]))
            st = []
            for c in cols:
                m = sorted(c)[len(c) // 2]
                mad = sorted(abs(v - m) for v in c)[len(c) // 2]
                st.append((m, 1.4826 * mad + 1e-3))
            self.stats[g] = st

    def __call__(self, x, g):
        st = self.stats.get(g) or next(iter(self.stats.values()))
        return math.sqrt(sum(((v - m) / s) ** 2 for v, (m, s) in zip(x, st)) / len(x))


def _c(n):
    return 2 * (math.log(n - 1) + 0.5772156649) - 2 * (n - 1) / n if n > 1 else 0.0


class IForest:
    def __init__(self, X, trees=200, sample=256, seed=0):
        r = random.Random(seed)
        self.n = min(sample, len(X)); lim = math.ceil(math.log2(max(2, self.n)))
        self.trees = [self._grow(r.sample(X, self.n), 0, lim, r) for _ in range(trees)]

    def _grow(self, X, d, lim, r):
        if d >= lim or len(X) <= 1:
            return ("leaf", len(X))
        f = r.randrange(len(X[0])); lo = min(x[f] for x in X); hi = max(x[f] for x in X)
        if lo == hi:
            return ("leaf", len(X))
        t = r.uniform(lo, hi)
        return ("node", f, t, self._grow([x for x in X if x[f] < t], d + 1, lim, r),
                self._grow([x for x in X if x[f] >= t], d + 1, lim, r))

    def _path(self, x, node, d=0):
        while node[0] == "node":
            node = node[3] if x[node[1]] < node[2] else node[4]; d += 1
        return d + _c(node[1])

    def __call__(self, x, g=None):
        return 2 ** (-sum(self._path(x, t) for t in self.trees) / len(self.trees) / _c(self.n))


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--base", default="datasets"); ap.add_argument("--events", nargs="+", default=EVENTS)
    a = ap.parse_args()
    v8 = os.path.join(a.base, "v8")
    hits = {m: collections.defaultdict(lambda: collections.defaultdict(list)) for m in ("rule", "rz", "iforest")}
    print(f"{'event':<16}{'hosts':>7}{'budget N':>10}  (N = hosts the behaviour rules alarm on)")
    for e in a.events:
        role = {n[0]: n[1] for n in json.load(open(os.path.join(a.base, e, "netmap.json")))["nodes"]}
        bg = bg_profiles(a.base, e, v8)
        plants = json.load(open(os.path.join(v8, e, "plant_results.json")))["plants"]
        grp = lambda s: "team" if role.get(s) == "team" else "other"
        X = [vec(p) for p in bg]; G = [grp(p["src"]) for p in bg]
        N = sum(p["behavior"] in ALARM for p in bg)
        print(f"{e:<16}{len(bg):>7}{N:>10}", flush=True)
        scorers = {"rz": RobustZ(X, G), "iforest": IForest(X)}
        for m, f in scorers.items():
            bgs = {p["src"]: f(x, g) for p, x, g in zip(bg, X, G)}
            for pl in plants:
                s = f(vec(pl["profile"]), grp(pl["src"]) if pl["place"] == "hidden" else "other")
                others = [v for h, v in bgs.items() if h != pl["src"]]  # a hidden plant replaces its host's profile
                rank = 1 + sum(v > s for v in others)
                hits[m][(pl["kind"], pl["place"])][e].append(int(rank <= N))
        for pl in plants:
            hits["rule"][(pl["kind"], pl["place"])][e].append(int(pl["behavior"] in ALARM))
    print("\n== R3: recall on R4's planted attacks at the rules' own daily alarm budget (95% CI, event bootstrap) ==")
    print(f"  {'attack':<11}{'place':<8}{'rules (R4)':<22}{'robust z':<22}{'isolation forest':<22}")
    tot = {m: collections.defaultdict(list) for m in hits}
    for kind in EXPECT:
        for place in PLACEMENTS[kind]:
            row = []
            for m in ("rule", "rz", "iforest"):
                per = hits[m][(kind, place)]
                row.append(fmt(cluster_ci([per[e] for e in a.events])))
                for e in a.events:
                    tot[m][e] += per[e]
            print(f"  {kind:<11}{place:<8}" + "".join(f"{c:<22}" for c in row))
    print(f"  {'all':<11}{'':<8}" + "".join(f"{fmt(cluster_ci([tot[m][e] for e in a.events])):<22}" for m in ("rule", "rz", "iforest")))
    print("\n  rules = the R4 behaviour label is an alarm label (any of scan?/flood/DoS?/exfil?/beacon/C2?)")
    # paired difference on the same plants: resample events, then plants within each, keeping each plant's pair
    r = random.Random(0)
    pairs = {m: {e: list(zip(tot[m][e], tot["rule"][e])) for e in a.events} for m in ("rz", "iforest")}
    for m in ("rz", "iforest"):
        ev = [pairs[m][e] for e in a.events if pairs[m][e]]
        d0 = sum(x - y for v in ev for x, y in v) / sum(len(v) for v in ev)
        bs = []
        for _ in range(2000):
            smp = [p for v in (ev[r.randrange(len(ev))] for _ in ev) for p in (v[r.randrange(len(v))] for _ in v)]
            bs.append(sum(x - y for x, y in smp) / len(smp))
        bs.sort()
        print(f"  {m} - rules, paired: {d0:+.1%} [{bs[50]:+.1%} to {bs[1949]:+.1%}]")


if __name__ == "__main__":
    sys.exit(main())
