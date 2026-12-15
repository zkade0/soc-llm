#!/usr/bin/env python3
"""V8 S6: richer behavioural features per source (docs/DEEP-PREREG.md). Merges the three Macs' s6_scan.py shares.

Features (per source host, whole event):
  dns_q, dns_names            DNS queries made / distinct names queried
  dns_entropy, dns_maxlab     mean Shannon entropy and max length of the leftmost label (>= 3-label names; tunnelling
                              and DGA names are long and random)
  dns_nx_frac, dns_txt_frac   share of NXDOMAIN answers / TXT queries
  tls_n, tls_nosni_frac       TLS connections made / share with no server name (straight to an IP: implants, C2)
  tls_selfsig_frac, tls_sni   share to self-signed certificates / distinct server names
  active_hours                distinct hours it opened connections in
  beacon_regularity           best (dst, port) series with >= 20 connections: 1 - MAD(gaps) / median gap, in [0, 1]
  beacon_period_s             that series' median gap; beacon_kind from beacon.py (regular / steady-rate / none)

  ./s6.py --merge                # datasets/v8/s6/parts/m*/<event>.json.gz -> datasets/v8/s6/<event>_s6.json
  ./s6.py --eval                 # S6 criterion on inv5: do the new features add discriminative power?"""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import argparse, collections, glob, gzip, json, math, os, statistics, sys
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
from beacon import beacon

D = os.path.join(HERE, "datasets", "v8", "s6")
EVENTS = ["quals", "invitationals2", "invitationals3", "invitationals4", "invitationals5", "invitationals6"]
S6F = ("dns_q", "dns_names", "dns_entropy", "dns_maxlab", "dns_nx_frac", "dns_txt_frac", "tls_n", "tls_nosni_frac",
       "tls_selfsig_frac", "tls_sni", "active_hours", "beacon_regularity")
LOG6 = {"dns_q", "dns_names", "dns_maxlab", "tls_n", "tls_sni", "active_hours"}


def merge(ev):
    out = features(sorted(glob.glob(os.path.join(D, "parts", "m*", f"{ev}.json.gz"))))
    json.dump(out, open(os.path.join(D, f"{ev}_s6.json"), "w"))
    print(f"{ev}: {len(out)} sources; beacon-like (regularity >= 0.8): {sum(1 for v in out.values() if v['beacon_regularity'] >= 0.8)}; "
          f"high-entropy DNS (>= 3.5 bits, >= 20 names): {sum(1 for v in out.values() if v['dns_entropy'] >= 3.5 and v['dns_names'] >= 20)}")


def features(files):
    """s6_scan.py shares (one per Mac, or one for a single capture set) -> per-source S6 features."""
    A = {}
    for f in files:
        for s, x in json.load(gzip.open(f, "rt")).items():
            a = A.setdefault(s, {"dns": [0, set(), 0.0, 0, 0, 0, 0], "tls": [0, 0, 0, set()], "hours": set(), "series": collections.defaultdict(list)})
            if "dns" in x:
                q, names, e, ne, ml, nx, txt = x["dns"]; d = a["dns"]
                d[0] += q; d[1].update(names); d[2] += e; d[3] += ne; d[4] = max(d[4], ml); d[5] += nx; d[6] += txt
            if "tls" in x:
                n, ns, ss, sni = x["tls"]; t = a["tls"]; t[0] += n; t[1] += ns; t[2] += ss; t[3].update(sni)
            a["hours"].update(x.get("hours", []))
            for k, v in x.get("series", {}).items():
                a["series"][k] += v
    out = {}
    for s, a in A.items():
        d, t = a["dns"], a["tls"]
        best = (0.0, 0.0, None)
        for k, ts in a["series"].items():
            if len(ts) < 20:
                continue
            ts = sorted(ts); gaps = [y - x for x, y in zip(ts, ts[1:]) if y - x > 0.5]
            if len(gaps) < 19:
                continue
            med = statistics.median(gaps)
            reg = max(0.0, 1 - statistics.median(abs(g - med) for g in gaps) / med) if med > 0 else 0.0
            if reg > best[0]:
                b = beacon(ts); best = (reg, med, b[0] if b else None)
        out[s] = {"dns_q": d[0], "dns_names": len(d[1]), "dns_entropy": round(d[2] / d[3], 3) if d[3] else 0.0, "dns_maxlab": d[4],
                  "dns_nx_frac": round(d[5] / d[0], 3) if d[0] else 0.0, "dns_txt_frac": round(d[6] / d[0], 3) if d[0] else 0.0,
                  "tls_n": t[0], "tls_nosni_frac": round(t[1] / t[0], 3) if t[0] else 0.0,
                  "tls_selfsig_frac": round(t[2] / t[0], 3) if t[0] else 0.0, "tls_sni": len(t[3]),
                  "active_hours": len(a["hours"]), "beacon_regularity": round(best[0], 3), "beacon_period_s": round(best[1], 1),
                  "beacon_kind": best[2]}
    return out


def s6vec(x):
    x = x or {}
    return [math.log1p(x.get(k, 0)) if k in LOG6 else float(x.get(k, 0)) for k in S6F]


def evaluate():
    """S6 criterion (DEEP-PREREG): inv5 sources with a hand label (malicious if any of their labels is) — leave-one-out
    logistic regression on the flow-profile features vs flow-profile + S6; AUC, paired DeLong."""
    from r1 import NumLogReg
    from r3 import vec
    from r5 import load_hand
    from stats_ci import auc, delong
    base = os.path.join(HERE, "datasets")
    prof = {json.loads(l)["src"]: json.loads(l) for l in open(os.path.join(base, "invitationals5", "flow_profiles.jsonl"))}
    s6 = json.load(open(os.path.join(D, "invitationals5_s6.json")))
    import label_build as lb
    lab = collections.defaultdict(int)
    for h in load_hand(base):
        s, _ = lb.ends(h[2])
        if s:
            lab[s] = max(lab[s], h[3])
    srcs = sorted(s for s in lab if s in prof)
    y = [lab[s] for s in srcs]
    print(f"== S6 on inv5: {len(srcs)} hand-labelled sources with a flow profile ({sum(y)} malicious) ==")
    for name, X in (("flow profile (today)", [vec(prof[s]) for s in srcs]),
                    ("S6 features alone", [s6vec(s6.get(s)) for s in srcs]),
                    ("flow profile + S6", [vec(prof[s]) + s6vec(s6.get(s)) for s in srcs])):
        p = []
        for i in range(len(srcs)):
            m = NumLogReg([x for j, x in enumerate(X) if j != i], [t for j, t in enumerate(y) if j != i], epochs=200)
            p.append(m(X[i]))
        evaluate.res[name] = p
        print(f"  {name:<24} leave-one-out AUC {auc([v for v, t in zip(p, y) if t], [v for v, t in zip(p, y) if not t]):.3f}")
    a0, a1, _, pv = delong(y, evaluate.res["flow profile (today)"], evaluate.res["flow profile + S6"])
    print(f"  + S6 − today: {a1:.3f} − {a0:.3f} = {a1 - a0:+.3f}, DeLong p = {pv:.4f} -> "
          f"{'adds discriminative power' if a1 > a0 and pv < 0.05 else 'not shown to add (n.s.)' if a1 > a0 else 'does not add'}")
    print("\n  per-feature AUC (malicious vs benign sources, single feature):")
    for k in S6F:
        v = [(s6.get(s) or {}).get(k, 0) for s in srcs]
        print(f"    {k:<18}{auc([a for a, t in zip(v, y) if t], [a for a, t in zip(v, y) if not t]):.3f}")


evaluate.res = {}


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--merge", action="store_true"); ap.add_argument("--eval", action="store_true")
    a = ap.parse_args()
    if a.merge:
        for e in EVENTS:
            merge(e)
    if a.eval:
        evaluate()


if __name__ == "__main__":
    main()
