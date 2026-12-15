#!/usr/bin/env python3
"""V8 G1: does the pipeline hold on other WRCCDC seasons? (docs/G1-PREREG.md). Samples of the 2024 (2024-02-17,
VM host "scruffy", 21 captures across the day) and 2025 (2025-02-08 qualifier, host "scruffy", 14 captures)
archives, ingested with day_ingest.py on the Macs. Team layout (detect_net.py): 10.100.1xx.0/24 both years, as 2026.

  ./g1.py --prep EVENT_DIR OUT_DIR    ON a Mac: events.jsonl.gz, flow_profiles.jsonl, host_os.json, ad.json.gz,
                                      summary.json (archetype mix, traffic direction mix, AD kinds, host types)
  ./g1.py --score OUT_DIR URL         4B (qclassd) on the signatures the cloud judged (flash_preds.jsonl) -> verdicts_4b.jsonl
  ./g1.py --eval DIR [DIR ...]        AUC of the 4B vs the cloud's call per year; archetype recurrence"""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import argparse, collections, glob, gzip, json, os, subprocess, sys, urllib.request
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)


def prep(ev, out):
    import zones, host_os, ad_detect, flow_profile as fp
    os.makedirs(out, exist_ok=True)
    with gzip.open(os.path.join(out, "events.jsonl.gz"), "wt") as g:
        for f in sorted(glob.glob(os.path.join(ev, "events", "*.jsonl.gz"))):
            for l in gzip.open(f, "rt"):
                g.write(l)
    subprocess.run([sys.executable, os.path.join(HERE, "pipeline", "flow_profile.py"), os.path.join(ev, "zeek"), "--out",
                    os.path.join(out, "flow_profiles.jsonl")], stdout=subprocess.DEVNULL)
    host_os.scan(os.path.join(out, "events.jsonl.gz"), os.path.join(out, "host_os.json"))
    ad_detect.scan(os.path.join(ev, "zeek"), os.path.join(out, "ad.json.gz"))
    dirs = collections.Counter(); dbytes = collections.Counter()
    for f in glob.glob(os.path.join(ev, "zeek", "*", "conn.log.gz")):
        for l in gzip.open(f, "rt", errors="replace"):
            if l.startswith("{"):
                r = json.loads(l); d = zones.direction(r.get("id.orig_h"), r.get("id.resp_h"))
                dirs[d] += 1; dbytes[d] += (r.get("orig_bytes") or 0) + (r.get("resp_bytes") or 0)
    prof = [json.loads(l) for l in open(os.path.join(out, "flow_profiles.jsonl"))]
    hos = json.load(open(os.path.join(out, "host_os.json")))["hosts"]
    ad = json.load(gzip.open(os.path.join(out, "ad.json.gz"), "rt"))
    s = {"events": sum(1 for _ in gzip.open(os.path.join(out, "events.jsonl.gz"), "rt")),
         "profiles": len(prof), "archetypes": dict(collections.Counter(p["behavior"] for p in prof)),
         "direction_flows": dict(dirs), "direction_MB": {k: round(v / 1e6, 1) for k, v in dbytes.items()},
         "host_types": dict(collections.Counter(x["os"] for x in hos.values())),
         "ad_kinds": dict(collections.Counter(r["kind"] for r in ad)), "ad_sources": len({r["src"] for r in ad if r["kind"] in ("dcsync", "netlogon-pwset2", "remote-exec", "coercion")})}
    json.dump(s, open(os.path.join(out, "summary.json"), "w"), indent=1)
    print(json.dumps(s, indent=1))


def score(out, url):
    import a3
    preds = [json.loads(l) for l in open(os.path.join(out, "flash_preds.jsonl"))]
    want = {p["signature"] for p in preds}
    text = {}
    for l in gzip.open(os.path.join(out, "events.jsonl.gz"), "rt"):
        e = json.loads(l)
        if e["sig"] in want and e["sig"] not in text:
            text[e["sig"]] = e["text"]
    sigs = [s for s in want if s in text]; res = {}
    for i in range(0, len(sigs), 20):
        b = sigs[i:i + 20]
        body = json.dumps({"question": a3.QUESTION, "options": None, "menu": "D", "texts": [text[s] for s in b]}).encode()
        r = json.load(urllib.request.urlopen(urllib.request.Request(url.rstrip("/") + "/classify", body, {"Content-Type": "application/json"}), timeout=900))
        for s, rr in zip(b, r["results"]):
            res[s] = rr["probs"]["yes"] if rr["probs"] else 0.5
    with open(os.path.join(out, "verdicts_4b.jsonl"), "w") as f:
        for s, p in res.items():
            f.write(json.dumps({"sig": s, "p": p}) + "\n")
    print(f"{out}: 4B scored {len(res)} signatures")


def evaluate(dirs):
    from stats_ci import auc, boot_auc_ci
    print("== G1: other seasons — local 4B vs the cloud's call, archetypes, traffic direction ==")
    for d in dirs:
        s = json.load(open(os.path.join(d, "summary.json")))
        cl = {json.loads(l)["signature"]: json.loads(l)["p"] for l in open(os.path.join(d, "flash_preds.jsonl")) if json.loads(l).get("p") is not None}
        v = {json.loads(l)["sig"]: json.loads(l)["p"] for l in open(os.path.join(d, "verdicts_4b.jsonl"))}
        k = [x for x in cl if x in v]; y = [int(cl[x] >= 0.5) for x in k]
        pos = [v[x] for x, t in zip(k, y) if t]; neg = [v[x] for x, t in zip(k, y) if not t]
        a = auc(pos, neg); _, lo, hi = boot_auc_ci(pos, neg)
        df = s["direction_flows"]; tot = sum(df.values())
        print(f"\n{os.path.basename(d.rstrip('/'))}: {s['events']:,} events, {s['profiles']} host profiles")
        print(f"  4B vs cloud: AUC {a:.3f} [{lo:.3f}-{hi:.3f}] on {len(k)} signatures ({sum(y)} cloud-malicious)")
        print(f"  archetypes: {s['archetypes']}")
        print(f"  traffic direction (flows): " + ", ".join(f"{k_} {v_ / tot:.1%}" for k_, v_ in sorted(df.items(), key=lambda kv: -kv[1])))
        print(f"  host types: {s['host_types']}; AD calls by kind: {s['ad_kinds']} (attack sources {s['ad_sources']})")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--prep", nargs=2); ap.add_argument("--score", nargs=2); ap.add_argument("--eval", nargs="+")
    a = ap.parse_args()
    prep(*a.prep) if a.prep else score(*a.score) if a.score else evaluate(a.eval)
