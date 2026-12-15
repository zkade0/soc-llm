#!/usr/bin/env python3
"""R1 student (V8-PLAN.md R1): a small, offline, interpretable classifier trained on the cloud teacher's verdicts
about behavioural profiles (r1_teacher.py). Stdlib only; read-only on inputs, writes only under datasets/v8/.

Features: r3.py's 11 profile features + 3 content counts per host (attack-tool user agents seen, Zeek notices /
Suricata alerts, tunnel-like DNS queries -- profile_triage.content(), what the teacher was also shown).
Model: logistic regression on standardised features, L2, trained on the teacher's probabilities (soft targets).
  1  leave-one-event-out: train on five events' teacher labels, score the sixth; AUC against the teacher's call
     (p >= 0.5) on the held-out event. No-answers (p = null) are left out.
  2  R4 planted attacks, at the same daily alarm budget as r3.py (N = hosts the behaviour rules alarm on): recall of
     the student trained on the OTHER five events, next to the rules and r3's isolation forest. Labels known by
     construction, so this is a check against truth, not against the teacher.
  3  interpretability: the full-data model's standardised weights.
  4  is it the student or the teacher? On a stratified sample of planted attacks the teacher also judged
     (r1_teacher.py --plants): recall at p >= 0.5 for teacher, student (held-out) and rules on the SAME plants, and
     the share of ordinary hosts (the random, non-alarm part of the teacher sample) each one flags.

  ./r1.py --base datasets"""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import argparse, collections, json, math, os, random, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from r3 import ALARM, EVENTS, IForest, LOGF, RAWF, vec
from plant import EXPECT, PLACEMENTS, cluster_ci
from stats_ci import boot_auc_ci, boot_ci, fmt

NAMES = [f"log {k}" for k in LOGF] + list(RAWF) + ["log tool UAs", "log alerts/notices", "log tunnel DNS"]


def content_flags(base, e):
    cache = os.path.join(base, "v8", e, "content_flags.json")
    if os.path.exists(cache):
        return json.load(open(cache))
    import profile_triage as pt
    c = pt.content(os.path.join(base, "v8", e, "events_all.jsonl.gz"))
    out = {s: [len(v["ua"]), v["alerts"], sum(v["dns"].values())] for s, v in c.items()
           if v["ua"] or v["alerts"] or v["dns"]}
    json.dump(out, open(cache, "w"))
    return out


def feat(p, cf):
    return vec(p) + [math.log1p(x) for x in cf.get(p["src"], [0, 0, 0])]


class NumLogReg:
    def __init__(self, X, y, l2=1e-2, epochs=300, lr=0.5):
        d = len(X[0])
        self.mu = [sum(x[j] for x in X) / len(X) for j in range(d)]
        self.sd = [math.sqrt(sum((x[j] - self.mu[j]) ** 2 for x in X) / len(X)) or 1.0 for j in range(d)]
        Z = [self._z(x) for x in X]
        self.w, self.b = [0.0] * d, 0.0
        for _ in range(epochs):  # full-batch gradient descent on cross-entropy with soft targets
            g, gb = [0.0] * d, 0.0
            for z, t in zip(Z, y):
                e = self._p(z) - t; gb += e
                for j in range(d):
                    g[j] += e * z[j]
            self.w = [w - lr * (gj / len(Z) + l2 * w) for w, gj in zip(self.w, g)]
            self.b -= lr * gb / len(Z)

    def _z(self, x):
        return [(v - m) / s for v, m, s in zip(x, self.mu, self.sd)]

    def _p(self, z):
        return 1 / (1 + math.exp(-max(-30, min(30, self.b + sum(w * v for w, v in zip(self.w, z))))))

    def __call__(self, x):
        return self._p(self._z(x))


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--base", default="datasets"); a = ap.parse_args()
    data, bgs, plants, cfs = {}, {}, {}, {}
    for e in EVENTS:
        v8 = os.path.join(a.base, "v8", e)
        bgs[e] = [json.loads(l) for l in open(os.path.join(v8, "bg_profiles.jsonl"))]
        plants[e] = json.load(open(os.path.join(v8, "plant_results.json")))["plants"]
        cfs[e] = content_flags(a.base, e)
        prof = {p["src"]: p for p in bgs[e]}
        tp = os.path.join(v8, "teacher_r1.jsonl")
        t = {}
        if os.path.exists(tp):
            for l in open(tp):
                x = json.loads(l)
                if x.get("p") is not None:
                    t[x["src"]] = x["p"]
        data[e] = [(feat(prof[s], cfs[e]), p) for s, p in t.items() if s in prof]
        print(f"{e:<16}{len(data[e]):>5} teacher-labelled profiles ({sum(p >= 0.5 for _, p in data[e])} malicious)", flush=True)
    have = [e for e in EVENTS if len(data[e]) >= 50]

    print("\n== 1. leave-one-event-out: student AUC against the teacher's call on the held-out event ==")
    models = {}
    for e in have:
        tr = [x for o in have if o != e for x in data[o]]
        models[e] = NumLogReg([x for x, _ in tr], [p for _, p in tr])
        te = data[e]
        pos = [models[e](x) for x, p in te if p >= 0.5]; neg = [models[e](x) for x, p in te if p < 0.5]
        print(f"  {e:<16} n={len(te):>4}  AUC {fmt(boot_auc_ci(pos, neg), pct=False) if pos and neg else 'n/a (one class)'}")

    print("\n== 2. R4 planted attacks at the rules' daily budget: student (trained on the other events) vs rules vs iForest ==")
    hits = {m: collections.defaultdict(lambda: collections.defaultdict(list)) for m in ("rules", "iforest", "student")}
    for e in have:
        N = sum(p["behavior"] in ALARM for p in bgs[e])
        sc = {"student": lambda p: models[e](feat(p, cfs[e]))}
        f = IForest([vec(p) for p in bgs[e]]); sc["iforest"] = lambda p: f(vec(p))
        for m, fn in sc.items():
            bs = {p["src"]: fn(p) for p in bgs[e]}
            for pl in plants[e]:
                prof = dict(pl["profile"], src=pl["src"])  # hidden plants keep their host's content; fresh have none
                s = fn(prof); rank = 1 + sum(v > s for h, v in bs.items() if h != pl["src"])
                hits[m][(pl["kind"], pl["place"])][e].append(int(rank <= N))
        for pl in plants[e]:
            hits["rules"][(pl["kind"], pl["place"])][e].append(int(pl["behavior"] in ALARM))
    print(f"  {'attack':<11}{'place':<8}" + "".join(f"{m:<22}" for m in hits))
    tot = {m: collections.defaultdict(list) for m in hits}
    for kind in EXPECT:
        for place in PLACEMENTS[kind]:
            row = []
            for m in hits:
                per = hits[m][(kind, place)]; row.append(fmt(cluster_ci([per[e] for e in have])))
                for e in have:
                    tot[m][e] += per[e]
            print(f"  {kind:<11}{place:<8}" + "".join(f"{c:<22}" for c in row))
    print(f"  {'all':<11}{'':<8}" + "".join(f"{fmt(cluster_ci([tot[m][e] for e in have])):<22}" for m in hits))
    r = random.Random(0)
    for m in ("student", "iforest"):
        ev = [list(zip(tot[m][e], tot["rules"][e])) for e in have]
        d0 = sum(x - y for v in ev for x, y in v) / sum(map(len, ev)); bs = []
        for _ in range(2000):
            smp = [q for v in (ev[r.randrange(len(ev))] for _ in ev) for q in (v[r.randrange(len(v))] for _ in v)]
            bs.append(sum(x - y for x, y in smp) / len(smp))
        bs.sort(); print(f"  {m} - rules, paired: {d0:+.1%} [{bs[50]:+.1%} to {bs[1949]:+.1%}]")

    print("\n== 4. teacher vs student vs rules on the same planted attacks (teacher sample) ==")
    rows = collections.defaultdict(lambda: {"t": [], "s": [], "r": []})
    fp = {"t": [], "s": [], "r": []}
    for e in have:
        tp = os.path.join(a.base, "v8", e, "teacher_plants.jsonl")
        if not os.path.exists(tp):
            continue
        for l in open(tp):
            x = json.loads(l)
            if x.get("p") is None:
                continue
            pl = plants[e][x["plant"]]; prof = dict(pl["profile"], src=pl["src"])
            for key in ((pl["kind"], pl["place"]), ("all", "")):
                rows[key]["t"].append(int(x["p"] >= 0.5)); rows[key]["s"].append(int(models[e](feat(prof, cfs[e])) >= 0.5))
                rows[key]["r"].append(int(pl["behavior"] in ALARM))
        prof = {p["src"]: p for p in bgs[e]}
        for l in open(os.path.join(a.base, "v8", e, "teacher_r1.jsonl")):
            x = json.loads(l)
            if x.get("p") is None or x["behavior"] in ALARM or x["src"] not in prof:
                continue  # ordinary hosts only (the random part of the teacher sample)
            fp["t"].append(int(x["p"] >= 0.5)); fp["s"].append(int(models[e](feat(prof[x["src"]], cfs[e])) >= 0.5))
            fp["r"].append(0)
    if rows:
        print(f"  {'attack':<11}{'place':<8}{'n':>4}  {'teacher':<20}{'student':<20}{'rules':<20}")
        for key in sorted(rows, key=lambda k: (k[0] == "all", k)):
            v = rows[key]
            print(f"  {key[0]:<11}{key[1]:<8}{len(v['t']):>4}  " + "".join(f"{fmt(boot_ci(v[m])):<20}" for m in "tsr"))
        print(f"  ordinary hosts flagged (n={len(fp['t'])}):  teacher {sum(fp['t']) / len(fp['t']):.0%}, "
              f"student {sum(fp['s']) / len(fp['s']):.0%}, rules 0% by construction (sampled from non-alarm hosts)")
    else:
        print("  (no teacher_plants.jsonl yet -- run r1_teacher.py --plants 5)")

    print("\n== 3. what the student learned (all events; standardised weights, + = more malicious) ==")
    full = NumLogReg([x for e in have for x, _ in data[e]], [p for e in have for _, p in data[e]])
    for w, n in sorted(zip(full.w, NAMES), key=lambda t: -abs(t[0])):
        print(f"  {w:+6.2f}  {n}")


if __name__ == "__main__":
    sys.exit(main())
