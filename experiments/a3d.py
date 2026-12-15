#!/usr/bin/env python3
"""A3d (docs/A3d-PREREG.md): does A3c's context prompt (arm B) replicate on the other five events?

  ./a3d.py --prepare [--base datasets]   # laptop: per event, the cloud-judged signatures + a capped silver-rule sample
                                         # -> datasets/v8/a3d/<event>_set.jsonl (small; copied to mac1)
  ./a3d.py --run [--dir DIR]             # ON mac1: qclassd (Qwen3.5-4B) on all three Macs; every text asked with the
                                         # production question (A) and the context question (B), menu D
  ./a3d.py --eval [--base datasets]
Labels: (1) the cloud's call (p >= 0.5) on its ~500 sampled signatures per event — note the cloud's prompt carries the
same context paragraph; (2) prompt-independent silver rules (bakeoff.py's event-agnostic POS/NEG regexes). No cloud calls."""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import argparse, collections, concurrent.futures, csv, json, os, random, re, sys, threading, time, urllib.request
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
import a3, a3c

EVENTS = ["quals", "invitationals2", "invitationals3", "invitationals4", "invitationals6"]
QUESTIONS = {"A": a3.QUESTION, "B": a3c.Q_CTX}
POS = {"attack tool UA": r"user_agent=(gobuster|sqlmap|WPScan|Mozilla/5\.0 \(compatible; Nmap|Nikto|hydra)",
       "zeek detection": r"note=(HTTP::SQL_Injection_Attacker|SSH::Password_Guessing)",
       "nmap probe": r"query=nmap|client=SSH-\d\.\d+-Nmap|cookie=nmap"}  # = bakeoff.py minus its two inv5-only rules
NEG = {"OS update": r"user_agent=(Debian APT-HTTP|Windows-Update-Agent|Microsoft BITS|Microsoft-Delivery-Optimization)",
       "big-vendor DNS/TLS": r"(query|server_name)=\S*\b(microsoft|windowsupdate|ubuntu|debian|mozilla|google|gstatic|"
                             r"apple|office|live|bing|msftconnecttest|digicert|github|cloudflare)\.(com|org|net|io)\b",
       "mDNS/LLMNR": r"-> (224\.0\.0\.251|ff02::fb|ff02::1:3)"}
CAP = 100
MACS = {"mac1": "127.0.0.1", "mac2": "mac2.local", "mac3": "mac3.local"}


def prepare(base):
    csv.field_size_limit(10 ** 9)
    out = os.path.join(base, "v8", "a3d"); os.makedirs(out, exist_ok=True)
    for e in EVENTS:
        cloud = {json.loads(l)["signature"]: json.loads(l)["p"] for l in open(os.path.join(base, e, "flash_preds.jsonl"))}
        rows = list(csv.DictReader(open(os.path.join(base, e, "signatures.csv"))))
        by = {r["signature"]: r for r in rows}; rnd = random.Random(f"a3d/{e}"); items = {}
        for s, p in cloud.items():
            if p is not None and s in by:
                items[s] = {"sig": s, "type": by[s]["type"], "text": by[s]["example"], "cloud": p}
        for lab, rules in ((1, POS), (0, NEG)):
            for name, rx in rules.items():
                hits = [r for r in rows if re.search(rx, r["example"])]
                for r in rnd.sample(hits, min(CAP, len(hits))):
                    it = items.setdefault(r["signature"], {"sig": r["signature"], "type": r["type"], "text": r["example"]})
                    it["silver"] = lab; it["rule"] = name
        with open(os.path.join(out, f"{e}_set.jsonl"), "w") as f:
            for it in items.values():
                f.write(json.dumps(it) + "\n")
        print(f"{e}: {sum('cloud' in i for i in items.values())} cloud-judged, "
              f"{collections.Counter(i.get('rule') for i in items.values() if 'rule' in i)}")


def run(d):
    sets = {e: [json.loads(l) for l in open(os.path.join(d, f"{e}_set.jsonl"))] for e in EVENTS}
    jobs = [(e, k) for e in EVENTS for k in QUESTIONS if not os.path.exists(os.path.join(d, f"{e}_{k}.jsonl"))]
    lock = threading.Lock(); q = list(jobs)

    def worker(mac):
        url = f"http://{MACS[mac]}:8097"
        while True:
            with lock:
                if not q:
                    return
                e, k = q.pop(0)
            t0 = time.time(); res = {}
            items = sets[e]
            for i in range(0, len(items), 20):
                b = items[i:i + 20]
                body = json.dumps({"question": QUESTIONS[k], "options": None, "menu": "D", "texts": [x["text"] for x in b]}).encode()
                r = json.load(urllib.request.urlopen(urllib.request.Request(url + "/classify", body,
                                                     {"Content-Type": "application/json"}), timeout=900))
                for x, rr in zip(b, r["results"]):
                    res[x["sig"]] = (rr["probs"]["yes"] if rr["probs"] else 0.5, rr["coverage"])
            with open(os.path.join(d, f"{e}_{k}.jsonl"), "w") as f:
                for s, (p, c) in res.items():
                    f.write(json.dumps({"sig": s, "p": p, "cov": c}) + "\n")
            with lock:
                print(f"[{time.strftime('%H:%M')}] {e} {k} on {mac}: {len(res)} in {time.time() - t0:.0f} s", flush=True)
    ths = [threading.Thread(target=worker, args=(m,)) for m in MACS]
    [t.start() for t in ths]; [t.join() for t in ths]
    print("A3D_RUN_DONE", flush=True)


def evaluate(base):
    from stats_ci import auc, delong
    d = os.path.join(base, "v8", "a3d")
    print("== A3d: production question (A) vs + context paragraph (B), Qwen3.5-4B one-token, five events ==\n")
    pool = {"all": ([], [], []), "non-HTTP": ([], [], [])}; per = {}
    print(f"  {'event':<16}{'n':>5}{'cloud+':>7}  {'AUC vs cloud A':>15}{'B':>7}{'p':>7}  | non-HTTP {'n':>4}{'A':>7}{'B':>7}{'p':>7}")
    for e in EVENTS:
        items = {json.loads(l)["sig"]: json.loads(l) for l in open(os.path.join(d, f"{e}_set.jsonl"))}
        sc = {k: {json.loads(l)["sig"]: json.loads(l)["p"] for l in open(os.path.join(d, f"{e}_{k}.jsonl"))} for k in QUESTIONS}
        cj = [s for s, i in items.items() if "cloud" in i]
        y = [int(items[s]["cloud"] >= 0.5) for s in cj]; A = [sc["A"][s] for s in cj]; B = [sc["B"][s] for s in cj]
        aa, ab, _, p = delong(y, A, B)
        nh = [i for i, s in enumerate(cj) if items[s]["type"] != "HTTP"]
        yn = [y[i] for i in nh]; na, nb, _, pn = delong(yn, [A[i] for i in nh], [B[i] for i in nh])
        per[e] = (ab - aa, nb - na)
        for key, idx in (("all", range(len(cj))), ("non-HTTP", nh)):
            for i in idx:
                pool[key][0].append(y[i]); pool[key][1].append(A[i]); pool[key][2].append(B[i])
        print(f"  {e:<16}{len(cj):>5}{sum(y):>7}  {aa:>15.3f}{ab:>7.3f}{p:>7.3f}  | {len(nh):>13}{na:>7.3f}{nb:>7.3f}{pn:>7.3f}")
    print()
    for key in pool:
        y, A, B = pool[key]; aa, ab, _, p = delong(y, A, B)
        tag = "   <- PRIMARY (pooled, all cloud-judged signatures)" if key == "all" else ""
        print(f"  pooled {key:<9} n {len(y):>5}: AUC vs cloud A {aa:.3f} -> B {ab:.3f} ({ab - aa:+.3f}), DeLong p = {p:.4f}{tag}")
    up = sum(v[0] > 0 for v in per.values())
    y, A, B = pool["all"]; aa, ab, _, p = delong(y, A, B)
    print(f"  B higher in {up} of {len(per)} events (all signatures); non-HTTP: {sum(v[1] > 0 for v in per.values())} of {len(per)}")
    print(f"  primary decision: {'SUPPORTED' if ab > aa and p < 0.05 and up >= 4 else 'not supported'} "
          f"(needs pooled p < 0.05 with B higher AND B higher in >= 4 of 5 events)")
    print("\n  secondary — prompt-independent silver rules (B must not lose more than 0.01 AUC):")
    for e in EVENTS:
        items = {json.loads(l)["sig"]: json.loads(l) for l in open(os.path.join(d, f"{e}_set.jsonl"))}
        sc = {k: {json.loads(l)["sig"]: json.loads(l)["p"] for l in open(os.path.join(d, f"{e}_{k}.jsonl"))} for k in QUESTIONS}
        sv = [s for s, i in items.items() if "silver" in i]
        y = [items[s]["silver"] for s in sv]
        if sum(y) < 2 or len(y) - sum(y) < 2:
            print(f"    {e:<16} silver n {len(sv)} ({sum(y)} pos): too few to score"); continue
        aa, ab, _, p = delong(y, [sc["A"][s] for s in sv], [sc["B"][s] for s in sv])
        fp = lambda k: sum(sc[k][s] >= 0.5 for s in sv if not items[s]["silver"]) / max(1, len(y) - sum(y))
        print(f"    {e:<16} silver n {len(sv):>3} ({sum(y):>3} pos): AUC A {aa:.3f} B {ab:.3f} p {p:.3f} "
              f"{'OK' if ab >= aa - 0.01 else 'WORSE'} | benign flagged A {fp('A'):.0%} B {fp('B'):.0%}")
    return 0


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--base", default=os.path.join(HERE, "datasets"))
    ap.add_argument("--dir", default=os.path.join(HERE, "datasets", "v8", "a3d"))
    ap.add_argument("--prepare", action="store_true"); ap.add_argument("--run", action="store_true")
    ap.add_argument("--eval", action="store_true")
    a = ap.parse_args()
    return prepare(a.base) if a.prepare else run(a.dir) if a.run else evaluate(a.base)


if __name__ == "__main__":
    sys.exit(main())
