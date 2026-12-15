#!/usr/bin/env python3
"""W2 (docs/W2-PREREG.md): the hour-batch analyst (W1) as one more voter in R2's label model. Read-only; no calls.

Test set: seeds 300-309 (plant_results_fresh3.json), per-host teacher on 5 per (attack, placement) per event
(teacher_plants_fresh3.jsonl), hour-batch analyst on every chunk of every hour holding one of those plants
(w1_calls_fresh3.jsonl, from `w1_run.py --tag _fresh3 --all-chunks`).

Voters: R2's rules, teacher, iforest, tool, notice (no beacon LF) plus
  hour   1 if the host scored >= 0.5 in any analyzed hour, 0 if analyzed and never >= 0.5, abstain if never in an
         analyzed hour or only in unanswered chunks (W1's definition: finish = length with no HOST line).
         A plant's own line is its vote in its hour; a hidden plant also carries its host's votes in the host's other
         analyzed hours (its day profile, which the other voters see, holds that real traffic too).
Label model: R2's Dawid-Skene, fitted on the real hosts only. Metric: R2's -- recall on the teacher-judged plants at
the rules' own population alarm rate (teacher sample reweighted to the population), ties get partial credit, event
bootstrap, paired differences.

  ./w2.py --base datasets"""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import argparse, collections, json, os, random, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from r1 import content_flags
from r2 import DawidSkene, votes
from r3 import ALARM, EVENTS, IForest, vec
from stats_ci import fmt
from w1_run import chunks

TAG = "_fresh3"
BASE_LFS = ("rules", "teacher", "iforest", "tool", "notice")  # R2c's no-beacon label model
W2_LFS = BASE_LFS + ("hour",)


def hour_votes(base, e, cf):
    """(host src -> vote, plant index -> vote, coverage stats) from the W2 hour-batch calls."""
    w = json.load(open(os.path.join(base, "v8", e, f"w1_hours{TAG}.json")))
    calls = {}
    for l in open(os.path.join(base, "v8", e, f"w1_calls{TAG}.jsonl")):
        c = json.loads(l); calls[c["chunk"]] = c
    host, plant = collections.defaultdict(list), {}
    plan = chunks(e, w, cf, all_chunks=True)
    sent = unanswered = 0
    for cid, h, rows in plan:
        c = calls.get(cid)
        sent += c is not None
        if not c or (c["finish"] == "length" and not c["n_listed"]):
            unanswered += 1
            continue
        for src, _, i in rows:
            hit = int(c["scores"].get(src, 0.0) >= 0.5)
            if i is None:
                host[src].append(hit)
            else:
                plant[i] = hit
    hv = {s: int(any(v)) for s, v in host.items()}
    pv = {}
    for pl in w["plants"]:
        own = [plant[pl["i"]]] if pl["i"] in plant else []
        other = host.get(pl["profile"]["src"], []) if pl["hidden"] else []
        pv[pl["i"]] = int(any(own + other)) if own + other else None
    return hv, pv, {"chunks": len(plan), "sent": sent, "unanswered": unanswered}


def recall_at_rate(rows, plants, rate, fn):
    """R2's cut: the score where the weighted alarm share reaches the rules' rate; ties at the cut get credit q."""
    mass = collections.defaultdict(float)
    for v, w, tp in rows:
        mass[fn(v, tp)] += w
    tot = sum(mass.values()) or 1; budget = rate * tot; above = 0.0; thr, q = min(mass), 1.0
    for sv in sorted(mass, reverse=True):
        if above + mass[sv] >= budget:
            thr, q = sv, (budget - above) / mass[sv]; break
        above += mass[sv]
    out = []
    for v, tp, cell in plants:
        sv = fn(v, tp); out.append(1.0 if sv > thr else q if sv == thr else 0.0)
    return out


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--base", default="datasets")
    a = ap.parse_args()
    pop, pl_votes, cov = {}, {}, {}
    for e in EVENTS:
        v8 = os.path.join(a.base, "v8", e)
        bg = [json.loads(l) for l in open(os.path.join(v8, "bg_profiles.jsonl"))]
        prof = {p["src"]: p for p in bg}
        cf = content_flags(a.base, e)
        f = IForest([vec(p) for p in bg]); sc = sorted(f(vec(p)) for p in bg)
        hi, med = sc[int(0.95 * len(sc))], sc[len(sc) // 2]
        tr = {json.loads(l)["src"]: json.loads(l)["p"] for l in open(os.path.join(v8, "teacher_r1.jsonl"))}
        hv, pv, cov[e] = hour_votes(a.base, e, cf)
        alarm = [p for p in bg if p["behavior"] in ALARM]; rest_n = len(bg) - len(alarm)
        sample = [json.loads(l) for l in open(os.path.join(v8, "teacher_sample.jsonl"))]
        n_rest_s = sum(p["behavior"] not in ALARM for p in sample)
        pop[e] = {"hosts": len(bg), "N": len(alarm), "rows": []}
        for p in sample:
            w = 1.0 if p["behavior"] in ALARM else rest_n / max(1, n_rest_s)
            v = votes(prof[p["src"]], cf, tr.get(p["src"]), f(vec(prof[p["src"]])), hi, med)
            v["hour"] = hv.get(p["src"])
            pop[e]["rows"].append((v, w, tr.get(p["src"])))
        plants = json.load(open(os.path.join(v8, f"plant_results{TAG}.json")))["plants"]
        pl_votes[e] = []
        for l in open(os.path.join(v8, f"teacher_plants{TAG}.jsonl")):
            x = json.loads(l); pl = plants[x["plant"]]; pp = dict(pl["profile"], src=pl["src"])
            v = votes(pp, cf, x["p"], f(vec(pp)), hi, med); v["hour"] = pv.get(x["plant"])
            pl_votes[e].append((v, x["p"], (pl["kind"], pl["place"])))
        cov[e]["pop_voted"] = sum(r[0]["hour"] is not None for r in pop[e]["rows"]) / len(pop[e]["rows"])
        cov[e]["pl_voted"] = sum(r[0]["hour"] is not None for r in pl_votes[e]) / max(1, len(pl_votes[e]))
    fit = [v for e in EVENTS for v, _, _ in pop[e]["rows"]]
    lm_h, lm_b = DawidSkene(fit, lfs=W2_LFS), DawidSkene(fit, lfs=BASE_LFS)

    print("== hour voter coverage (share of hosts / plants with a non-abstaining hour vote) ==")
    for e in EVENTS:
        c = cov[e]
        print(f"  {e:<16} chunks {c['chunks']:>3} (sent {c['sent']}, unanswered {c['unanswered']}) | "
              f"population sample {c['pop_voted']:.0%} | plants {c['pl_voted']:.0%}")
    print("\n== label model with the hour voter: P(vote | class); abstain share last ==")
    print(f"  class prior P(malicious) = {lm_h.prior:.2f}")
    for lf in W2_LFS:
        t1, t0 = lm_h.theta[(lf, 1)], lm_h.theta[(lf, 0)]
        print(f"  {lf:<8} says 1: {t1[0]:.2f} if malicious, {t0[0]:.2f} if benign | says 0: {t1[1]:.2f} / {t0[1]:.2f}"
              f" | abstains {t1[2]:.2f} / {t0[2]:.2f}")

    scorers = {"LM + hour": lambda v, tp: lm_h(v),
               "rules alone": lambda v, tp: 1.0 if v["rules"] == 1 else 0.0,
               "LM, no hour": lambda v, tp: lm_b(v),
               "hour alone": lambda v, tp: 1.0 if v["hour"] == 1 else 0.0}  # abstain = not flagged
    print("\n== recall on teacher-judged planted attacks at the rules' daily alarm rate (event-weighted host population) ==")
    res = {m: {} for m in scorers}; cells = {m: collections.defaultdict(list) for m in scorers}
    for e in EVENTS:
        rate = pop[e]["N"] / pop[e]["hosts"]
        for m, fn in scorers.items():
            res[m][e] = recall_at_rate(pop[e]["rows"], pl_votes[e], rate, fn)
            for (_, _, cell), hit in zip(pl_votes[e], res[m][e]):
                cells[m][cell].append(hit)
        print(f"  {e:<16}alarm rate {rate:.1%}  " + "  ".join(f"{m} {sum(res[m][e]) / len(res[m][e]):.0%}" for m in scorers))
    from plant import cluster_ci
    print(f"\n  {'pooled':<26}" + "".join(f"{m:<22}" for m in scorers))
    print(f"  {'all plants':<26}" + "".join(f"{fmt(cluster_ci([res[m][e] for e in EVENTS])):<22}" for m in scorers))
    for cell in sorted(cells["LM + hour"]):
        print(f"  {cell[0] + ' ' + cell[1]:<26}" + "".join(f"{sum(cells[m][cell]) / len(cells[m][cell]):<22.0%}" for m in scorers))
    r = random.Random(0)
    # the 4th pair is post-hoc (added 2026-11-15 after the run): R2c's question on a third fresh set; appended last
    # so the pre-registered three keep their bootstrap draws
    for m1, m in (("LM + hour", "rules alone"), ("LM + hour", "LM, no hour"), ("hour alone", "rules alone"),
                  ("LM, no hour", "rules alone")):
        ev = [list(zip(res[m1][e], res[m][e])) for e in EVENTS]; bs = []
        d0 = sum(x - y for v in ev for x, y in v) / sum(map(len, ev))
        for _ in range(2000):
            smp = [q for v in (ev[r.randrange(len(ev))] for _ in ev) for q in (v[r.randrange(len(v))] for _ in v)]
            bs.append(sum(x - y for x, y in smp) / len(smp))
        bs.sort(); print(f"  {m1} - {m}, paired: {d0:+.1%} [{bs[50]:+.1%} to {bs[1949]:+.1%}]"
                         + ("   <- PRIMARY (W2 pre-registration)" if (m1, m) == ("LM + hour", "rules alone") else "")
                         + ("   <- post-hoc: R2c replication" if m1 == "LM, no hour" else ""))


if __name__ == "__main__":
    sys.exit(main())
