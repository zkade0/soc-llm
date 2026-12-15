#!/usr/bin/env python3
"""Compare classifier models without hand labels (runs on mac1, next to the dataset).
  bakeoff.py run --name qwen3.5-4b-4bit [--urls ...]   classify the eval set with whatever qclassd serves now
  bakeoff.py report                                    compare every model run so far
  bakeoff.py run --name X --variant D|W|AB [--fewshot f.json] --silver-only   fairness round (docs/FAIRNESS-PLAN.md)
  bakeoff.py fair --ref <qwen run prefix>              FAIRNESS-PLAN metrics: macro-AUC over 5 rule groups, own-threshold
                                                       P/R, coverage check, paired bootstrap of each model's best vs ref
Eval set (same for every model, from dataset/signatures.csv):
  silver labels - rows whose answer doesn't depend on any model: attack tools / Zeek detections / the beacon (1),
                  OS updates / big-vendor DNS+TLS / mDNS (0). Capped per rule so gobuster can't dominate.
  hard set      - every non-HTTP signature + a random slice of other HTTP: no labels, used to see where models
                  disagree and how spread out their scores are (a model that says 0.5 to everything is useless).
Silver labels are the easy cases, so they bound accuracy from above; the watch list shows the known hard cases."""
import argparse, collections, csv, json, os, random, re, time, threading, queue, urllib.request

a = argparse.ArgumentParser()
a.add_argument("mode", choices=["run", "report", "fair"])
a.add_argument("--variant", choices=["D", "W", "AB"], default="D", help="answer menu: 1/0 digits, yes/no words, A/B both orders")
a.add_argument("--fewshot", help='JSON list of {"text": ..., "attack": true|false}: example turns in the cached prefix')
a.add_argument("--silver-only", action="store_true", help="classify only the 782 silver rows")
a.add_argument("--ref", default="qwen3.5-4b-4bit", help="fair: run-name prefix of the reference model")
a.add_argument("--name")
a.add_argument("--dataset", default=os.path.expanduser("~/wrccdc/invitationals5/dataset"))
a.add_argument("--out", default=os.path.expanduser("~/wrccdc/bakeoff"))
a.add_argument("--urls", default="http://127.0.0.1:8097,http://10.0.12.2:8097,http://10.0.13.3:8097")
a.add_argument("--debias", action="store_true", help="ask with options A=malicious/B=benign and swapped, average: "
               "cancels a model's preference for one answer token (Llama/Gemma lean to 0, Granite to 1)")
a.add_argument("--question", default="Is this network event likely malicious or attacker activity (for example scanning, "
               "brute force, exploitation, command-and-control, lateral movement, or data exfiltration)?")
args = a.parse_args()
os.makedirs(args.out, exist_ok=True)

POS = {"attack tool UA": r"user_agent=(gobuster|sqlmap|WPScan|Mozilla/5\.0 \(compatible; Nmap|Nikto|hydra)",
       "zeek detection": r"note=(HTTP::SQL_Injection_Attacker|SSH::Password_Guessing)",
       "nmap probe": r"query=nmap|client=SSH-\d\.\d+-Nmap|cookie=nmap",
       "beacon to 10.193.202.204": r"-> 10\.193\.202\.204:80 expected=HTTP",
       "exe from 10.234.234.234": r"^FILE 10\.234\.234\.234 .*x-dosexec"}
NEG = {"OS update": r"user_agent=(Debian APT-HTTP|Windows-Update-Agent|Microsoft BITS|Microsoft-Delivery-Optimization)",
       "big-vendor DNS/TLS": r"(query|server_name)=\S*\b(microsoft|windowsupdate|ubuntu|debian|mozilla|google|gstatic|"
                             r"apple|office|live|bing|msftconnecttest|digicert|github|cloudflare)\.(com|org|net|io)\b",
       "mDNS/LLMNR": r"-> (224\.0\.0\.251|ff02::fb|ff02::1:3)"}
CAP = 300
WATCH = {"beacon (114 team hosts -> 10.193.202.204)": r"-> 10\.193\.202\.204:80 expected=HTTP",
         "SSH login from the gobuster host": r"^SSH 10\.198\.226\.77:\d+ .*auth_success=True",
         "exe pushed by 10.234.234.234": r"^FILE 10\.234\.234\.234 .*x-dosexec",
         "team box -> pastebin.com": r"server_name=pastebin\.com",
         "WordPress ip-api.com lookups (benign?)": r"GET ip-api\.com/json/",
         "SQLi notice": r"SQL_Injection_Attacker"}


def eval_set():
    rows = list(csv.DictReader(open(os.path.join(args.dataset, "signatures.csv"))))
    rnd = random.Random(1)
    silver, hard = {}, {}
    for lab, rules in ((1, POS), (0, NEG)):
        for name, rx in rules.items():
            hits = [r for r in rows if re.search(rx, r["example"])]
            for r in rnd.sample(hits, min(CAP, len(hits))):
                silver[r["signature"]] = (lab, name)
    other_http = [r for r in rows if r["type"] == "HTTP" and "gobuster" not in r["example"]]
    for r in [r for r in rows if r["type"] != "HTTP"] + rnd.sample(other_http, min(1500, len(other_http))):
        hard[r["signature"]] = r
    ex = {r["signature"]: r["example"] for r in rows}
    return silver, hard, ex


silver, hard, ex = eval_set()
if args.debias:
    args.variant = "AB"
if args.mode == "run":
    todo = list(dict.fromkeys(list(silver) + ([] if args.silver_only else list(hard))))
    shots = json.load(open(args.fewshot)) if args.fewshot else []
    q, res, lock = queue.Queue(), {}, threading.Lock()
    for i in range(0, len(todo), 20):
        q.put(todo[i:i + 20])
    t0 = time.time()

    def worker(url):
        while True:
            try:
                b = q.get_nowait()
            except queue.Empty:
                return
            def ask(options, menu="D"):
                lab = (lambda atk: "malicious" if atk else "benign") if options else (lambda atk: "yes" if atk else "no")
                body = json.dumps({"question": args.question, "options": options, "menu": menu, "texts": [ex[k] for k in b],
                                   "examples": [[e["text"], lab(e["attack"])] for e in shots]}).encode()
                return json.load(urllib.request.urlopen(urllib.request.Request(url + "/classify", body,
                                                        {"Content-Type": "application/json"}), timeout=900))["results"]
            if args.variant == "AB":
                r1, r2 = ask(["malicious", "benign"]), ask(["benign", "malicious"])
                out = [((x["probs"]["malicious"] + y["probs"]["malicious"]) / 2, (x["coverage"] + y["coverage"]) / 2)
                       for x, y in zip(r1, r2)]
            else:
                out = [(x["probs"]["yes"], x["coverage"]) for x in ask(None, args.variant)]
            with lock:
                for k, o in zip(b, out):
                    res[k] = o
                if len(res) % 500 < 20:
                    print(f"{len(res)}/{len(todo)} ({len(res) / (time.time() - t0):.1f}/s)", flush=True)

    ths = [threading.Thread(target=worker, args=(u,)) for u in args.urls.split(",") for _ in range(2)]
    [t.start() for t in ths]; [t.join() for t in ths]
    el = time.time() - t0
    with open(os.path.join(args.out, f"{args.name}.jsonl"), "w") as f:
        f.write(json.dumps({"_meta": {"name": args.name, "n": len(res), "seconds": round(el), "per_s": round(len(res) / el, 2),
                                      "variant": args.variant, "fewshot": args.fewshot, "silver_only": args.silver_only}}) + "\n")
        for k, (p, c) in res.items():
            f.write(json.dumps({"sig": k, "p": p, "cov": c}) + "\n")
    print(f"{args.name}: {len(res)} signatures in {el / 60:.1f} min ({len(res) / el:.1f}/s)")
elif args.mode == "fair":
    GROUP = {"attack tool UA": "attack-UA", "OS update": "benign-OS-update", "big-vendor DNS/TLS": "benign-vendor",
             "mDNS/LLMNR": "benign-mDNS"}  # every other attack rule -> attack-other (pooled: <10 rows each)
    grp = {k: GROUP.get(r, "attack-other" if y else "?") for k, (y, r) in silver.items()}
    GROUPS = ["attack-UA", "attack-other", "benign-OS-update", "benign-vendor", "benign-mDNS"]

    def auc(pos, neg):  # Mann-Whitney with average ranks for ties
        allv = sorted([(v, 1) for v in pos] + [(v, 0) for v in neg])
        rank_sum, i = 0.0, 0
        while i < len(allv):
            j = i
            while j < len(allv) and allv[j][0] == allv[i][0]:
                j += 1
            r = (i + j + 1) / 2  # average 1-based rank of the tie block
            rank_sum += r * sum(t for _, t in allv[i:j]); i = j
        return (rank_sum - len(pos) * (len(pos) + 1) / 2) / (len(pos) * len(neg))

    def group_aucs(sc, rows):
        att = [sc[k] for k in rows if silver[k][0]]; ben = [sc[k] for k in rows if not silver[k][0]]
        out = {}
        for g in GROUPS:
            gv = [sc[k] for k in rows if grp[k] == g]
            out[g] = auc(gv, ben) if g.startswith("attack") else auc(att, gv)
        return out

    runs = {}
    for fn in sorted(os.listdir(args.out)):
        if fn.endswith(".jsonl"):
            L = [json.loads(l) for l in open(os.path.join(args.out, fn))]
            d = {x["sig"]: x for x in L[1:]}
            if all(k in d for k in silver):
                runs[L[0]["_meta"]["name"]] = (L[0]["_meta"], d)
    rows = list(silver)
    ys = [silver[k][0] for k in rows]
    print(f"{'run':44}{'valid':>6}{'cov':>6}{'macro':>8}{'pooled':>8}" + "".join(f"{g[:12]:>14}" for g in GROUPS) +
          f"{'thr@R.95':>9}{'P@R.95':>8}{'sig/s':>7}")
    res = {}
    for name, (meta, d) in runs.items():
        sc = {k: d[k]["p"] for k in rows}
        cov = sum(d[k]["cov"] for k in rows) / len(rows)
        ga = group_aucs(sc, rows); macro = sum(ga.values()) / len(ga)
        pooled = auc([sc[k] for k in rows if silver[k][0]], [sc[k] for k in rows if not silver[k][0]])
        att = sorted((sc[k] for k in rows if silver[k][0]), reverse=True)
        thr = att[max(0, -(-len(att) * 95 // 100) - 1)]  # highest threshold with recall >= 0.95
        fl = [k for k in rows if sc[k] >= thr]
        prec = sum(silver[k][0] for k in fl) / len(fl)
        res[name] = (macro, cov >= 0.8, sc)
        print(f"{name[:44]:44}{'yes' if cov >= .8 else 'NO':>6}{cov:6.2f}{macro:8.4f}{pooled:8.4f}" +
              "".join(f"{ga[g]:14.4f}" for g in GROUPS) + f"{thr:9.3f}{prec:8.1%}{meta['per_s']:7.1f}")
    # best valid variant per model (run names: <model>-<variant>[-fs])
    model_of = lambda n: n.rsplit("-", 2)[0] if n.endswith("-fs") else n.rsplit("-", 1)[0]
    best = {}
    for n, (m, ok, _) in res.items():
        if ok and (model_of(n) not in best or m > res[best[model_of(n)]][0]):
            best[model_of(n)] = n
    ref = next((n for mdl, n in best.items() if mdl.startswith(args.ref)), None)
    print(f"\nbest valid variant per model; paired stratified bootstrap (1000, seed 1) of macro-AUC vs {ref}:")
    rnd = random.Random(1)
    by_g = {g: [k for k in rows if grp[k] == g] for g in GROUPS}
    # stratified: resample rows within each rule group (same resamples for every model -> paired)
    samples = [{g: [rnd.choice(by_g[g]) for _ in by_g[g]] for g in GROUPS} for _ in range(1000)]

    def macro_on(sc, pick):
        ben = [sc[k] for g in GROUPS if g.startswith("benign") for k in pick[g]]
        att = [sc[k] for g in GROUPS if g.startswith("attack") for k in pick[g]]
        vals = [auc([sc[k] for k in pick[g]], ben) if g.startswith("attack") else auc(att, [sc[k] for k in pick[g]]) for g in GROUPS]
        return sum(vals) / len(vals)
    ref_boot = [macro_on(res[ref][2], p) for p in samples] if ref else []
    for mdl, n in sorted(best.items(), key=lambda kv: -res[kv[1]][0]):
        line = f"  {mdl:34} best={n.split(mdl)[-1] or n:10} macro={res[n][0]:.4f}"
        if ref and n != ref:
            diff = sorted(macro_on(res[n][2], p) - r for p, r in zip(samples, ref_boot))
            lo, hi = diff[24], diff[974]
            d0 = res[n][0] - res[ref][0]
            beats = d0 > 0.01 and lo > 0
            line += f"  diff={d0:+.4f} 95% CI [{lo:+.4f}, {hi:+.4f}]  {'BEATS REF' if beats else 'does not beat ref'}"
        print(line)
else:
    runs = {}
    for fn in sorted(os.listdir(args.out)):
        if fn.endswith(".jsonl"):
            L = [json.loads(l) for l in open(os.path.join(args.out, fn))]
            runs[L[0]["_meta"]["name"]] = (L[0]["_meta"], {d["sig"]: d for d in L[1:]})
    ys = {k: y for k, (y, _) in silver.items()}
    print(f"eval set: {len(silver)} silver-labelled ({sum(ys.values())} attack / {len(ys) - sum(ys.values())} benign), "
          f"{len(hard)} hard/unlabelled\n")

    def auc(sc):  # probability a random attack row outranks a random benign row
        pos = [sc[k] for k, y in ys.items() if y and k in sc]; neg = [sc[k] for k, y in ys.items() if not y and k in sc]
        return sum((p > n) + 0.5 * (p == n) for p in pos for n in neg) / (len(pos) * len(neg) or 1)

    print(f"{'model':28}{'sig/s':>7}{'AUC':>7}  {'P@.5':>5} {'R@.5':>5}  {'P@.8':>5} {'R@.8':>5}  {'cov':>5}  {'hard: spread':>12}")
    for name, (meta, d) in runs.items():
        sc = {k: v["p"] for k, v in d.items()}
        line = f"{name:28}{meta['per_s']:7.1f}{auc(sc):7.3f}"
        for t in (0.5, 0.8):
            fl = [k for k in ys if sc.get(k, 0) >= t]
            tp = sum(ys[k] for k in fl)
            line += f"  {tp / (len(fl) or 1):5.0%} {tp / (sum(ys.values()) or 1):5.0%}"
        hs = sorted(sc[k] for k in hard if k in sc)
        spread = hs[int(len(hs) * .9)] - hs[int(len(hs) * .1)] if hs else 0  # 10th-90th percentile gap
        line += f"  {sum(v['cov'] for v in d.values()) / len(d):5.2f}  {spread:12.2f}"
        print(line)
    print("\nper rule (share scored >= 0.5; attack rules should be high, benign rules low):")
    rules = sorted({r for _, r in silver.values()})
    print(f"{'rule':30}" + "".join(f"{n[:16]:>18}" for n in runs))
    for rule in rules:
        ks = [k for k, (_, r) in silver.items() if r == rule]
        print(f"{rule[:30]:30}" + "".join(f"{sum(d[k]['p'] >= .5 for k in ks if k in d) / len(ks):18.0%}" for _, d in runs.values()))
    print("\nwatch list (mean p):")
    for label, rx in WATCH.items():
        ks = [k for k in set(silver) | set(hard) if re.search(rx, ex[k])]
        print(f"{label[:44]:44}" + "".join(f"{sum(d[k]['p'] for k in ks if k in d) / (len(ks) or 1):8.2f}" for _, d in runs.values()) + f"   ({len(ks)} sigs)")
    names = list(runs)
    if len(names) > 1:
        base = runs[names[0]][1]
        print(f"\nvs {names[0]} on the hard set (|p difference| > 0.3):")
        for n in names[1:]:
            d = runs[n][1]
            diff = [(d[k]["p"] - base[k]["p"], k) for k in hard if k in d and k in base and abs(d[k]["p"] - base[k]["p"]) > .3]
            print(f"  {n}: {len(diff)} signatures ({sum(x > 0 for x, _ in diff)} higher, {sum(x < 0 for x, _ in diff)} lower); biggest:")
            for x, k in sorted(diff, key=lambda t: -abs(t[0]))[:4]:
                print(f"    {x:+.2f}  {ex[k][:100]}")
