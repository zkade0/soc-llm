#!/usr/bin/env python3
"""AD-FEED (docs/AD-FEED.md): feed the AD attack detections (ad_detect.py) back into netmap's red list, the
scoring-engine rule and the R2 label model. Stdlib only; read-only on inputs; laptop (small files).

AD-attack source = a source with DCSync, a ZeroLogon-style password reset, >= 50 Netlogon authenticate attempts to one
DC, remote service/task creation, coercion or an RC4 Kerberos ticket request (ad_detect kinds) — observed protocol
calls, never a profile label.

  ./ad_feed.py            # 1 netmap: AD sources netmap already calls red vs missed -> datasets/v8/ad_feed/<e>_netmap.json
                          # 2 scoring-engine rule: AD sources the profile rule labels "scoring-engine?" (whitewashed)
                          # 3 R2: label model with a 7th LF "ad" vs the six-LF model, on inv5's hand-labelled sources"""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import collections, glob, gzip, json, os, sys
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
B = os.path.join(HERE, "datasets"); V8 = os.path.join(B, "v8")
EVENTS = ["quals", "invitationals2", "invitationals3", "invitationals4", "invitationals5", "invitationals6"]
STRONG = {"dcsync", "netlogon-pwset2", "remote-exec", "coercion", "kerberoast"}


def ad_sources(e):
    rows = [r for f in glob.glob(os.path.join(V8, "ad_parts", f"*_{e}.json.gz")) for r in json.load(gzip.open(f, "rt"))]
    au = collections.Counter()
    for r in rows:
        if r["kind"] == "netlogon-auth3":
            au[(r["src"], r["dst"])] += r["n"]
    src = collections.defaultdict(collections.Counter)
    for r in rows:
        if r["kind"] in STRONG or (r["kind"] == "netlogon-auth3" and au[(r["src"], r["dst"])] >= 50):
            src[r["src"]][r["kind"]] += r["n"]
    return src


def main():
    import zones
    out = os.path.join(V8, "ad_feed"); os.makedirs(out, exist_ok=True)
    AD = {e: ad_sources(e) for e in EVENTS}
    print("== 1. netmap red list ==")
    print(f"  {'event':<16}{'AD sources':>11}{'netmap red/c2':>15}{'missed':>8}  where the missed ones sit (netmap role)")
    for e in EVENTS:
        nm = json.load(open(os.path.join(B, e, "netmap.json")))
        role = {n[0]: n[1] for n in nm["nodes"]}
        red = {h for h, r in role.items() if r in ("red", "c2")}
        miss = [s for s in AD[e] if s not in red]
        where = collections.Counter(role.get(s, "collapsed (scoring / other / rotating node)") for s in miss)
        print(f"  {e:<16}{len(AD[e]):>11}{len(AD[e]) - len(miss):>15}{len(miss):>8}  {dict(where)}")
        for s in miss:  # promote: one red node per AD source, evidence = its AD calls
            nm["nodes"].append([s, "red", "", 1, 0, 0, {f"ad:{k}": v for k, v in AD[e][s].items()}, []])
        nm["meta"] = dict(nm.get("meta") or {}, ad_feed=f"{len(miss)} AD-attack sources added as red (ad_feed.py)")
        json.dump(nm, open(os.path.join(out, f"{e}_netmap.json"), "w"))
    print("\n== 2. scoring-engine rule (flow_profile label) on AD-attack sources ==")
    for e in EVENTS:
        prof = {json.loads(l)["src"]: json.loads(l) for l in open(os.path.join(B, e, "flow_profiles.jsonl"))}
        lab = collections.Counter(prof[s]["behavior"] if s in prof else "no profile (< 20 flows)" for s in AD[e])
        print(f"  {e:<16} {dict(lab)}")
    r2_test(AD)


def r2_test(AD):
    """Six-LF vs seven-LF (+ad) Dawid-Skene, fitted on the R2 host samples of all six events (unlabelled), scored on
    inv5's hand-labelled sources (malicious if any of the source's labels is). AUC + paired DeLong."""
    import label_build as lb
    from r1 import content_flags
    from r2 import LFS, DawidSkene, votes
    from r3 import IForest, vec
    from r5 import load_hand
    from stats_ci import auc, delong
    fit6, fit7, ctx = [], [], {}
    for e in EVENTS:
        v8 = os.path.join(V8, e)
        bg = [json.loads(l) for l in open(os.path.join(v8, "bg_profiles.jsonl"))]
        prof = {p["src"]: p for p in bg}; cf = content_flags(B, e)
        f = IForest([vec(p) for p in bg]); sc = sorted(f(vec(p)) for p in bg)
        hi, med = sc[int(0.95 * len(sc))], sc[len(sc) // 2]
        tr = {json.loads(l)["src"]: json.loads(l)["p"] for l in open(os.path.join(v8, "teacher_r1.jsonl"))}
        ctx[e] = (prof, cf, f, hi, med, tr)
        for l in open(os.path.join(v8, "teacher_sample.jsonl")):
            s = json.loads(l)["src"]
            if s not in prof:
                continue
            v = votes(prof[s], cf, tr.get(s), f(vec(prof[s])), hi, med)
            fit6.append(v); fit7.append(dict(v, ad=1 if s in AD[e] else None))
    lm6 = DawidSkene(fit6); lm7 = DawidSkene(fit7, lfs=LFS + ("ad",))
    t1, t0 = lm7.theta[("ad", 1)], lm7.theta[("ad", 0)]
    print(f"\n== 3. R2 label model + 'ad' LF (fitted unlabelled on {len(fit7)} sampled hosts, 6 events) ==")
    print(f"  learned: ad says 1 in {t1[0]:.3f} of malicious hosts, {t0[0]:.4f} of benign")
    prof, cf, f, hi, med, tr = ctx["invitationals5"]
    lab = collections.defaultdict(int)
    for h in load_hand(B):
        s, _ = lb.ends(h[2])
        if s:
            lab[s] = max(lab[s], h[3])
    srcs = sorted(s for s in lab if s in prof); y = [lab[s] for s in srcs]
    p6, p7 = [], []
    for s in srcs:
        v = votes(prof[s], cf, tr.get(s), f(vec(prof[s])), hi, med)
        p6.append(lm6(v)); p7.append(lm7(dict(v, ad=1 if s in AD["invitationals5"] else None)))
    a6_, a7_, _, p = delong(y, p6, p7)
    n_ad = sum(1 for s in srcs if s in AD["invitationals5"])
    print(f"  inv5 hand-labelled sources with a profile: {len(srcs)} ({sum(y)} malicious; {n_ad} are AD-attack sources)")
    print(f"  six LFs {a6_:.3f}  ->  + ad {a7_:.3f}  ({a7_ - a6_:+.3f}, DeLong p = {p:.4f})")


if __name__ == "__main__":
    main()
