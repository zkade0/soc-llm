#!/usr/bin/env python3
"""A4 (V8-PLAN.md, docs/A4-PREREG.md): the two-tier cascade. The local 4B scores every signature; the weighted-Platt
calibrator (A1) turns that into p_cal; a fixed share of the day's signatures -- the call budget -- goes to the cloud
adjudicator, whose verdict replaces the 4B's. Which signatures go is decided from the day's (unlabelled) score
distribution only:
  band      the budget's worth of signatures whose p_cal is nearest 0.5 (|logit p_cal| smallest)
  band+top  half the budget on the band, half on the highest p_cal (confirm before alerting); union, so overlap
            means slightly fewer calls
Stdlib only.

  ./cascade.py --eval [--out docs/A4-RESULTS.txt]        # offline on the 199 inv5 hand labels: every budget vs the
                                                         # 4B alone and the cloud on everything (no calls)
  ./cascade.py --route datasets/invitationals6 --budget 0.05 [--policy band]   # -> cascade_route.txt
  ./cloud_adjudicate.py datasets/invitationals6 --sigs datasets/invitationals6/cascade_route.txt   # cloud (run via !)
  ./cascade.py --merge datasets/invitationals6 --budget 0.05 [--policy band]   # -> cascade_scores.csv + cost"""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import argparse, csv, json, math, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from calibrate import load_calibrator, logit
from r5 import ci, load_hand, verdicts, wci
from stats_ci import delong

csv.field_size_limit(10 ** 8)
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CAL = os.path.join(HERE, "calibration", "qwen3.5-4b-inv5.json")
BUDGETS = (0.01, 0.02, 0.05, 0.10, 0.20, 0.30, 0.50)  # share of the day's signatures sent to the cloud
POLICIES = ("band", "band+top")
COST_PER_CALL = 0.00021  # metered DeepSeek-Flash $/call (CLAUDE.md, docs/COST.md); $0 on the opencode-go subscription


def day_scores(d):
    """signature -> raw 4B p for every scored signature of the event (verdicts file, else signatures.csv)."""
    v = verdicts(d)
    if not v:
        for r in csv.DictReader(open(os.path.join(d, "signatures.csv"))):
            if r["p_malicious"]:
                v[r["signature"]] = float(r["p_malicious"])
    return v


def router(day_raw, budget, policy, cal):
    """A predicate raw p -> routed?, fixed from the day's distribution. Signatures sharing a raw score are routed
    together, so the realised share can exceed the budget slightly; it is reported."""
    pc = sorted(cal(p) for p in day_raw)
    n = len(pc)
    band_share = budget if policy == "band" else budget / 2
    k = max(1, round(band_share * n))
    dist = sorted(abs(logit(p)) for p in pc)
    d_cut = dist[k - 1]
    top_cut = pc[n - max(1, round(budget / 2 * n))] if policy == "band+top" else float("inf")

    def routed(p_raw):
        q = cal(p_raw)
        return abs(logit(q)) <= d_cut or q >= top_cut
    share = sum(routed_raw for routed_raw in (abs(logit(q)) <= d_cut or q >= top_cut for q in pc)) / n
    return routed, share


def evaluate(out=None):
    lines = []
    say = lambda s="": (print(s), lines.append(s))
    cal = load_calibrator(CAL)
    d5 = os.path.join(HERE, "datasets", "invitationals5")
    day = list(day_scores(d5).values())
    hand = load_hand(os.path.join(HERE, "datasets"))
    y = [x[3] for x in hand]; w = [x[6] for x in hand]
    p4 = [x[4] for x in hand]; cloud = [x[5] if x[5] is not None else 0.5 for x in hand]
    say(f"== A4 cascade on the inv5 hand labels (n={len(y)}, malicious={sum(y)}; cloud missing for "
        f"{sum(x[5] is None for x in hand)}, scored 0.5 as in R5) ==")
    say(f"   day: {len(day):,} scored signatures; calls = share x day; metered ${COST_PER_CALL}/call")
    say("   sample AUC = the 199 as drawn; whole-day = bands re-weighted (R5). DeLong on the sample, paired.\n")
    hdr = f"  {'scorer':<22}{'share':>7}{'calls':>8}{'$':>7}  {'sample AUC':<22}{'whole-day AUC':<22}{'vs cloud (DeLong)':<24}{'vs 4B':<17}top25/49"
    say(hdr)

    def row(name, s, share):
        a_c, a_s, z, p = delong(y, cloud, s) if s is not cloud else (0, 0, 0, 1)
        a_4, a_s2, z4, p4_ = delong(y, p4, s) if s is not p4 else (0, 0, 0, 1)
        order = sorted(range(len(y)), key=lambda i: -s[i])
        t25, t49 = sum(y[i] for i in order[:25]) / 25, sum(y[i] for i in order[:49]) / 49
        vs_c = "" if s is cloud else f"{a_s - a_c:+.3f} p={p:.3f}"
        vs_4 = "" if s is p4 else f"{a_s2 - a_4:+.3f} p={p4_:.3f}"
        calls = round(share * len(day))
        say(f"  {name:<22}{share:>6.1%}{calls:>8,}{calls * COST_PER_CALL:>7.2f}  {ci(y, s):<22}{wci(y, s, w):<22}"
            f"{vs_c:<24}{vs_4:<17}{t25:.0%}/{t49:.0%}")
        return a_s - a_c, p

    row("4B alone", p4, 0.0)
    row("cloud on everything", cloud, 1.0)
    found = {}
    for pol in POLICIES:
        say("")
        for b in BUDGETS:
            routed, share = router(day, b, pol, cal)
            s = [c if routed(r) else cal(r) for r, c in zip(p4, cloud)]
            diff, p = row(f"{pol} {b:.0%}", s, share)
            if pol not in found and p >= 0.05 and diff >= -0.02:
                found[pol] = (b, share)
    say("\n  pre-registered criterion (docs/A4-PREREG.md): smallest budget whose AUC is within noise of the cloud on"
        "\n  everything -- DeLong p >= 0.05 AND point estimate no more than 0.02 below:")
    for pol in POLICIES:
        say(f"    {pol:<10} " + (f"{found[pol][0]:.0%} budget ({found[pol][1]:.1%} of signatures realised)"
                                  if pol in found else "none of the budgets"))
    if out:
        open(out, "w").write("\n".join(lines) + "\n"); print(f"\nwrote {out}")


def route(d, budget, policy):
    cal = load_calibrator(CAL)
    day = day_scores(d)
    routed, share = router(list(day.values()), budget, policy, cal)
    sigs = [s for s, p in day.items() if routed(p)]
    path = os.path.join(d, "cascade_route.txt")
    open(path, "w").write("\n".join(sigs) + "\n")
    cached = set()
    cp = os.path.join(d, "flash_preds.jsonl")
    if os.path.exists(cp):
        cached = {json.loads(l)["signature"] for l in open(cp)}
    new = sum(s not in cached for s in sigs)
    print(f"{len(sigs):,} of {len(day):,} signatures routed ({share:.1%}); {len(sigs) - new:,} already in "
          f"flash_preds.jsonl, {new:,} new calls (~${new * COST_PER_CALL:.2f} metered) -> {path}")


def merge(d, budget, policy):
    cal = load_calibrator(CAL)
    day = day_scores(d)
    routed, share = router(list(day.values()), budget, policy, cal)
    cloud = {}
    cp = os.path.join(d, "flash_preds.jsonl")
    if os.path.exists(cp):
        for l in open(cp):
            r = json.loads(l)
            if r.get("p") is not None:
                cloud[r["signature"]] = r["p"]
    path = os.path.join(d, "cascade_scores.csv")
    n_r = n_miss = 0
    with open(path, "w", newline="") as f:
        wr = csv.writer(f); wr.writerow(["signature", "p_4b", "p_calibrated", "routed", "p_cloud", "p_final"])
        for s, p in sorted(day.items(), key=lambda kv: -kv[1]):
            q = cal(p); r = routed(p); c = cloud.get(s) if r else None
            n_r += r; n_miss += r and c is None
            wr.writerow([s, f"{p:.4f}", f"{q:.4f}", int(r), "" if c is None else c, f"{c if c is not None else q:.4f}"])
    print(f"{n_r:,} of {len(day):,} routed ({share:.1%}); {n_miss:,} routed without a cloud verdict (kept p_cal: run "
          f"cloud_adjudicate.py --sigs first) -> {path}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--eval", action="store_true"); ap.add_argument("--out")
    ap.add_argument("--route"); ap.add_argument("--merge")
    ap.add_argument("--budget", type=float, default=0.05); ap.add_argument("--policy", default="band", choices=POLICIES)
    a = ap.parse_args()
    if a.eval:
        return evaluate(a.out)
    if a.route:
        return route(a.route, a.budget, a.policy)
    if a.merge:
        return merge(a.merge, a.budget, a.policy)
    ap.print_help()


if __name__ == "__main__":
    sys.exit(main())
