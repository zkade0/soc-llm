#!/usr/bin/env python3
"""A6b (docs/DEEP-PREREG.md amendment): A5's FH texts + the non-pcap deep facts (AD actions, S6 behaviour) on A3d's
five cloud-judged sets; agreement with the cloud's call.
  ./a6b.py --prepare     # laptop -> datasets/v8/a6b/<event>_{factshost,deepnp}.jsonl
  ./a6b.py --run         # ON mac1 (dir datasets/v8/a6b): qclassd on all three Macs
  ./a6b.py               # eval"""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import argparse, collections, glob, gzip, json, os, sys, threading, time, urllib.request
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
EVENTS = ["quals", "invitationals2", "invitationals3", "invitationals4", "invitationals6"]
ARMS = {"FH": "factshost", "FS": "deepnp"}
MACS = {"mac1": "127.0.0.1", "mac2": "mac2.local", "mac3": "mac3.local"}


def ctx(base, e):
    v8 = os.path.join(base, "v8")
    s6 = json.load(open(os.path.join(v8, "s6", f"{e}_s6.json")))
    ad = collections.defaultdict(lambda: collections.defaultdict(lambda: [0, set()]))
    for f in glob.glob(os.path.join(v8, "ad_parts", f"*_{e}.json.gz")):
        for r in json.load(gzip.open(f, "rt")):
            a = ad[r["src"]][r["kind"]]; a[0] += r["n"]; a[1].add(r["dst"])
    return {}, {}, {}, s6, ad, collections.Counter(), collections.defaultdict(set)


def prepare(base):
    import a6, label_build as lb
    out = os.path.join(base, "v8", "a6b"); os.makedirs(out, exist_ok=True)
    for e in EVENTS:
        C = ctx(base, e); n = k = 0
        fh = [json.loads(l) for l in open(os.path.join(base, "v8", "a5", f"{e}_factshost.jsonl"))]
        with open(os.path.join(out, f"{e}_factshost.jsonl"), "w") as f1, open(os.path.join(out, f"{e}_deepnp.jsonl"), "w") as f2:
            for r in fh:
                s, d = lb.ends(r["text"].split("\n")[0])
                parts = (a6.deep_line("source", s, C) if s else []) + (a6.deep_line("destination", d, C) if d else [])
                n += 1; k += bool(parts)
                f1.write(json.dumps(r) + "\n")
                f2.write(json.dumps({"sig": r["sig"], "text": r["text"] + ("\n[deep facts from the logs] " + " | ".join(parts) if parts else "")}) + "\n")
        print(f"{e}: {n} texts, {k} with a deep line")


def run(d):
    import a3
    jobs = [(e, a) for e in EVENTS for a in ARMS if not os.path.exists(os.path.join(d, f"{e}_{a}.scores.jsonl"))]
    lock = threading.Lock()

    def worker(mac):
        url = f"http://{MACS[mac]}:8097"
        while True:
            with lock:
                if not jobs:
                    return
                e, a = jobs.pop(0)
            items = [json.loads(l) for l in open(os.path.join(d, f"{e}_{ARMS[a]}.jsonl"))]
            t0 = time.time(); res = {}
            for i in range(0, len(items), 20):
                b = items[i:i + 20]
                body = json.dumps({"question": a3.QUESTION, "options": None, "menu": "D", "texts": [x["text"] for x in b]}).encode()
                r = json.load(urllib.request.urlopen(urllib.request.Request(url + "/classify", body, {"Content-Type": "application/json"}), timeout=900))
                for x, rr in zip(b, r["results"]):
                    res[x["sig"]] = rr["probs"]["yes"] if rr["probs"] else 0.5
            with open(os.path.join(d, f"{e}_{a}.scores.jsonl"), "w") as f:
                for s, p in res.items():
                    f.write(json.dumps({"sig": s, "p": p}) + "\n")
            with lock:
                print(f"[{time.strftime('%H:%M')}] {e} {a} on {mac}: {len(res)} in {time.time() - t0:.0f} s", flush=True)
    ths = [threading.Thread(target=worker, args=(m,)) for m in MACS]
    [t.start() for t in ths]; [t.join() for t in ths]
    print("A6B_RUN_DONE", flush=True)


def evaluate(base):
    from stats_ci import auc, delong
    d = os.path.join(base, "v8", "a6b"); py, P = [], {a: [] for a in ARMS}
    print("== A6b: agreement with the cloud's call (AUC), FH vs FS (+ AD actions, S6 behaviour) ==")
    for e in EVENTS:
        items = {json.loads(l)["sig"]: json.loads(l) for l in open(os.path.join(base, "v8", "a3d", f"{e}_set.jsonl"))}
        sc = {a: {json.loads(l)["sig"]: json.loads(l)["p"] for l in open(os.path.join(d, f"{e}_{a}.scores.jsonl"))} for a in ARMS}
        sig = [s for s, i in items.items() if "cloud" in i and all(s in sc[a] for a in ARMS)]
        y = [int(items[s]["cloud"] >= 0.5) for s in sig]
        cov = sum(1 for l in open(os.path.join(d, f"{e}_deepnp.jsonl")) if "[deep facts" in l)
        r = {a: auc([sc[a][s] for s, t in zip(sig, y) if t], [sc[a][s] for s, t in zip(sig, y) if not t]) for a in ARMS}
        print(f"  {e:<16} n {len(sig):>4} (deep line on {cov}): FH {r['FH']:.3f}  FS {r['FS']:.3f}  ({r['FS'] - r['FH']:+.3f})")
        py += y
        for a in ARMS:
            P[a] += [sc[a][s] for s in sig]
    a0, a1, _, p = delong(py, P["FH"], P["FS"])
    print(f"\n  PRIMARY pooled FS − FH: {a1:.3f} − {a0:.3f} = {a1 - a0:+.3f}, DeLong p = {p:.4f} -> "
          f"{'supported' if a1 > a0 and p < 0.05 else 'not supported'}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--base", default=os.path.join(HERE, "datasets"))
    ap.add_argument("--prepare", action="store_true"); ap.add_argument("--run", action="store_true")
    a = ap.parse_args()
    prepare(a.base) if a.prepare else run(os.path.join(a.base, "v8", "a6b")) if a.run else evaluate(a.base)
