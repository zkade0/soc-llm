#!/usr/bin/env python3
"""R2 weak supervision (V8-PLAN.md R2): independent noisy labelling functions (LFs) vote on each host; a label model
learns each LF's reliability from their agreements (Dawid-Skene EM) -- no labels used. Stdlib only; read-only on
inputs. Evaluated on R4 planted attacks the teacher also judged (r1_teacher.py --plants), at the rules' own daily
alarm rate, measured on the HOST POPULATION (the teacher sample is reweighted: every alarm host + a random 300 of the
rest, so each sampled "rest" host stands for |rest| / 300 hosts).

LFs (1 = malicious, 0 = benign, None = abstain), fixed before evaluation:
  rules    behaviour label is an alarm (scan?, flood/DoS?, exfil?, beacon/C2?) -> 1; scoring-engine? -> 0
  teacher  cloud p >= 0.7 -> 1; p <= 0.3 -> 0
  iforest  r3.py isolation-forest score in the event's top 5 % -> 1; below the event median -> 0
  tool     an attack-tool user agent was seen from the host -> 1
  notice   a Zeek notice / Suricata alert was raised by the host -> 1
  beacon   >= 1 periodic beacon series -> 1
Ties at the alarm cut-off get partial credit (expected recall under random tie-breaking).
Label model: per LF and class a 3-way distribution over (1, 0, abstain), class prior; EM from majority vote; fitted on
the real hosts of all six events (plants never enter the fit).

  ./r2.py --base datasets [--tag _fresh]   # --tag: R2b's pre-registered test on fresh seeds (docs/R2b-PREREG.md),
                                          # adds the 'interleave' and 'label model, no beacon LF' scorers"""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import argparse, collections, json, math, os, random, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from r1 import content_flags
from r3 import ALARM, EVENTS, IForest, vec
from stats_ci import fmt

LFS = ("rules", "teacher", "iforest", "tool", "notice", "beacon")


def votes(p, cf, teacher_p, ifs, if_hi, if_med):
    c = cf.get(p["src"], [0, 0, 0])
    return {"rules": 1 if p["behavior"] in ALARM else 0 if p["behavior"] == "scoring-engine?" else None,
            "teacher": None if teacher_p is None else 1 if teacher_p >= 0.7 else 0 if teacher_p <= 0.3 else None,
            "iforest": 1 if ifs >= if_hi else 0 if ifs < if_med else None,
            "tool": 1 if c[0] else None, "notice": 1 if c[1] else None,
            "beacon": 1 if p["beacon_series"] >= 1 else None}


KEY = {1: 0, 0: 1, None: 2}


class DawidSkene:
    def __init__(self, V, iters=50, lfs=LFS):
        self.lfs = lfs
        post = []
        for v in V:  # init: majority of non-abstaining votes
            k = [x for x in v.values() if x is not None]
            post.append(0.5 if not k else (sum(k) + 0.5) / (len(k) + 1))
        for _ in range(iters):
            self.prior = min(0.99, max(0.01, sum(post) / len(post)))
            self.theta = {}
            for lf in self.lfs:
                for y in (1, 0):
                    cnt = [1.0, 1.0, 1.0]  # Laplace
                    for v, q in zip(V, post):
                        cnt[KEY[v[lf]]] += q if y else 1 - q
                    s = sum(cnt); self.theta[(lf, y)] = [c / s for c in cnt]
            post = [self(v) for v in V]

    def __call__(self, v):
        l1, l0 = math.log(self.prior), math.log(1 - self.prior)
        for lf in self.lfs:
            l1 += math.log(self.theta[(lf, 1)][KEY[v[lf]]]); l0 += math.log(self.theta[(lf, 0)][KEY[v[lf]]])
        return 1 / (1 + math.exp(max(-50, min(50, l0 - l1))))


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--base", default="datasets"); ap.add_argument("--tag", default="")
    a = ap.parse_args()
    pop, pl_votes, pl_cells = {}, {}, {}
    for e in EVENTS:
        v8 = os.path.join(a.base, "v8", e)
        bg = [json.loads(l) for l in open(os.path.join(v8, "bg_profiles.jsonl"))]
        prof = {p["src"]: p for p in bg}
        cf = content_flags(a.base, e)
        f = IForest([vec(p) for p in bg]); sc = sorted(f(vec(p)) for p in bg)
        hi, med = sc[int(0.95 * len(sc))], sc[len(sc) // 2]
        tr = {json.loads(l)["src"]: json.loads(l)["p"] for l in open(os.path.join(v8, "teacher_r1.jsonl"))}
        alarm = [p for p in bg if p["behavior"] in ALARM]; rest_n = len(bg) - len(alarm)
        sample = [json.loads(l) for l in open(os.path.join(v8, "teacher_sample.jsonl"))]
        n_rest_s = sum(p["behavior"] not in ALARM for p in sample)
        pop[e] = {"hosts": len(bg), "N": len(alarm), "rows": []}
        for p in sample:
            w = 1.0 if p["behavior"] in ALARM else rest_n / max(1, n_rest_s)
            pop[e]["rows"].append((votes(prof[p["src"]], cf, tr.get(p["src"]), f(vec(prof[p["src"]])), hi, med), w,
                                   tr.get(p["src"])))
        plants = json.load(open(os.path.join(v8, f"plant_results{a.tag}.json")))["plants"]
        pl_votes[e] = []
        for l in open(os.path.join(v8, f"teacher_plants{a.tag}.jsonl")):
            x = json.loads(l); pl = plants[x["plant"]]; pp = dict(pl["profile"], src=pl["src"])
            pl_votes[e].append((votes(pp, cf, x["p"], f(vec(pp)), hi, med), x["p"], (pl["kind"], pl["place"])))
    lm = DawidSkene([v for e in EVENTS for v, _, _ in pop[e]["rows"]])
    lm_nb = DawidSkene([v for e in EVENTS for v, _, _ in pop[e]["rows"]], lfs=tuple(x for x in LFS if x != "beacon"))

    print("== label model: what it learned about each LF (P(vote | class); abstain share in brackets) ==")
    print(f"  class prior P(malicious) = {lm.prior:.2f}")
    for lf in LFS:
        t1, t0 = lm.theta[(lf, 1)], lm.theta[(lf, 0)]
        print(f"  {lf:<8} says 1: {t1[0]:.2f} if malicious, {t0[0]:.2f} if benign | says 0: {t1[1]:.2f} / {t0[1]:.2f}"
              f" | abstains {t1[2]:.2f} / {t0[2]:.2f}")

    # each scorer on the host population and on the plants; recall at the rules' own alarm rate (per event)
    scorers = {"label model": lambda v, tp: lm(v),
               "teacher p alone": lambda v, tp: -1 if tp is None else tp,
               "rules alone": lambda v, tp: 1.0 if v["rules"] == 1 else 0.0,
               "majority vote": lambda v, tp: (lambda k: sum(k) / len(k) if k else 0.0)([x for x in v.values() if x is not None])}
    if a.tag:  # R2b pre-registered scorers
        scorers["LM, no beacon LF"] = lambda v, tp: lm_nb(v)
        scorers["interleave"] = None  # set-based, handled below
    print("\n== recall on teacher-judged planted attacks at the rules' daily alarm rate (event-weighted host population) ==")
    res = {m: collections.defaultdict(list) for m in scorers}
    cells = {m: collections.defaultdict(list) for m in scorers}
    for e in EVENTS:
        rate = pop[e]["N"] / pop[e]["hosts"]
        for m, fn in scorers.items():
            if fn is None:  # interleave: alternate picks from the rules' alarms and the label model's ranking (both
                rows = pop[e]["rows"]  # ordered by label-model posterior) until the day's alarm mass is spent
                tot = sum(w for _, w, _ in rows); budget = rate * tot
                for v, tp, cell in pl_votes[e]:
                    allr = [(lm(rv), rw, i) for i, (rv, rw, _) in enumerate(rows)] + [(lm(v), 0.0, "plant")]
                    L = sorted(allr, key=lambda t: -t[0])
                    A = [t for t in L if (t[2] == "plant" and v["rules"] == 1) or (t[2] != "plant" and rows[t[2]][0]["rules"] == 1)]
                    seen, acc, hit, ia, il, turn = set(), 0.0, 0, 0, 0, 0
                    while acc < budget and (ia < len(A) or il < len(L)):
                        lst = A if (turn % 2 == 0 and ia < len(A)) or il >= len(L) else L
                        if lst is A:
                            t = A[ia]; ia += 1
                        else:
                            t = L[il]; il += 1
                        turn += 1
                        if t[2] in seen:
                            continue
                        seen.add(t[2]); acc += t[1]
                        if t[2] == "plant":
                            hit = 1; break
                    res[m][e].append(hit); cells[m][cell].append(hit)
                continue
            mass = collections.defaultdict(float)
            for v, w, tp in pop[e]["rows"]:
                mass[fn(v, tp)] += w
            tot = sum(mass.values()) or 1; budget = rate * tot; above = 0.0; thr, q = min(mass), 1.0
            for sv in sorted(mass, reverse=True):  # cut where the weighted alarm share reaches the rules' rate;
                if above + mass[sv] >= budget:     # hosts tied at the cut get partial credit q (= expected recall
                    thr, q = sv, (budget - above) / mass[sv]; break  # under random tie-breaking)
                above += mass[sv]
            for v, tp, cell in pl_votes[e]:
                sv = fn(v, tp); hit = 1.0 if sv > thr else q if sv == thr else 0.0
                res[m][e].append(hit); cells[m][cell].append(hit)
        print(f"  {e:<16}alarm rate {rate:.1%}  " + "  ".join(f"{m} {sum(res[m][e]) / len(res[m][e]):.0%}" for m in scorers))
    from plant import cluster_ci
    print(f"\n  {'pooled':<26}" + "".join(f"{m:<22}" for m in scorers))
    print(f"  {'all plants':<26}" + "".join(f"{fmt(cluster_ci([res[m][e] for e in EVENTS])):<22}" for m in scorers))
    for cell in sorted(cells["label model"]):
        print(f"  {cell[0] + ' ' + cell[1]:<26}" + "".join(f"{sum(cells[m][cell]) / len(cells[m][cell]):<22.0%}" for m in scorers))
    r = random.Random(0)
    pairs = [("label model", m) for m in ("teacher p alone", "rules alone", "majority vote")]
    if a.tag:
        pairs += [("interleave", "rules alone"), ("LM, no beacon LF", "rules alone"), ("LM, no beacon LF", "label model")]
    for m1, m in pairs:
        ev = [list(zip(res[m1][e], res[m][e])) for e in EVENTS]; bs = []
        d0 = sum(x - y for v in ev for x, y in v) / sum(map(len, ev))
        for _ in range(2000):
            smp = [q for v in (ev[r.randrange(len(ev))] for _ in ev) for q in (v[r.randrange(len(v))] for _ in v)]
            bs.append(sum(x - y for x, y in smp) / len(smp))
        bs.sort(); print(f"  {m1} - {m}, paired: {d0:+.1%} [{bs[50]:+.1%} to {bs[1949]:+.1%}]"
                         + ("   <- PRIMARY (R2b pre-registration)" if (m1, m) == ("interleave", "rules alone") else ""))


if __name__ == "__main__":
    sys.exit(main())
