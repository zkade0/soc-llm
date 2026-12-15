#!/usr/bin/env python3
"""Phases 2+3 of a whole-day run (on mac1): read every events/*.jsonl.gz from day_ingest.py, give each distinct
signature exactly one verdict from the qclassd classifiers (mac1-3, in parallel; resumable via verdicts.jsonl), then
write the dataset:
  OUT/dataset/events.jsonl.gz   every event + p_malicious (verdict of its signature) + p_context (see below)
  OUT/dataset/signatures.csv    one row per signature: type, events, source hosts, first/last seen, p, p_context, example
  OUT/dataset/findings.md       ranked findings (highest-p signatures, grouped by type) for a human
  OUT/dataset/README.md         what the columns mean and how it was made
  day_classify.py --out ~/wrccdc/invitationals5 [--urls ...]"""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import argparse, collections, csv, datetime, glob, gzip, json, os, queue, socket, threading, time, urllib.request

a = argparse.ArgumentParser()
a.add_argument("--out", required=True)
a.add_argument("--urls", default="http://127.0.0.1:8097,http://10.0.12.2:8097,http://10.0.13.3:8097")
a.add_argument("--question", default="Is this network event likely malicious or attacker activity (for example scanning, "
               "brute force, exploitation, command-and-control, lateral movement, or data exfiltration)?")
a.add_argument("--context", action="store_true", help="add day-level host context (context.py -> context.json) to each "
               "event's text and coarse tags to its signature; own cache variant (-ctx)")
a.add_argument("--menu", choices=["D", "W"], default="D", help="answer menu (docs/FAIRNESS-PLAN.md): D = 1/0, W = yes/no")
a.add_argument("--fewshot", help="few-shot examples JSON (fewshot-inv5.json); part of the cache key")
a.add_argument("--model", default="mlx-community/Qwen3.5-4B-4bit")
a.add_argument("--src-weight", type=float, default=0.9,
               help="p_context = max(p, weight * worst p >= 0.9 seen from the same source that day)")
a.add_argument("--src-min", type=int, default=5, help="distinct signatures >= 0.9 before a source counts as flagged "
               "(one odd browser request shouldn't taint a whole team server)")
a.add_argument("--timeout", type=int, default=600, help="per-request read timeout (s); lower it so a dropped "
               "connection (half-open socket after a network blip) is retried quickly instead of hanging")
a.add_argument("--copy-seconds", type=float, default=0, help="time day.sh spent gathering events onto mac1")
a.add_argument("--max-sigs", type=int, default=0, help="classify only the top-N signatures by event volume (SOC "
               "triage by prevalence); 0 = all. Use when HTTP path brute-forcing explodes the signature count -- "
               "the single-event tail is one finding (web content scanning), not N findings. Rest left unscored.")
a.add_argument("--min-events", type=int, default=1, help="classify only signatures seen >= N times. Filters the "
               "high-cardinality brute-force tail (each unique gobuster path = one event); that enumeration is a "
               "source-level behaviour the flow/behavioural layer handles, not N per-signature findings.")
a.add_argument("--coarsen", action="store_true", help="S2 (V8-PLAN.md): collapse HTTP content-discovery paths "
               "(events_lib.coarsen: scan-tool UA, or > 500 distinct paths per source/method/UA that day) to one "
               "'<enum>' signature per group; costs one extra read of the events")
a.add_argument("--calibration", help="calibrator JSON (calibrate.py --a1 --save, V8-PLAN.md A1): adds p_calibrated to "
               "events and signatures.csv; p_malicious stays raw")
args = a.parse_args()
out = os.path.expanduser(args.out)
ds = os.path.join(out, "dataset"); os.makedirs(ds, exist_ok=True)
iso = lambda t: datetime.datetime.fromtimestamp(t, datetime.timezone.utc).isoformat(timespec="seconds")

T = {"start": time.time()}
CTX = json.load(open(os.path.join(out, "context.json")))["hosts"] if args.context else {}


def with_context(r):
    """Coarse tags go into the signature (bounded number of cache entries); the specifics go into the text."""
    s, d = CTX.get(r["src"] or "", {}), CTX.get(r["dst"] or "", {})
    tags, say = [], []
    if s.get("scanner"):
        tags.append("src:scanner"); say.append(f"src scanned/swept in {s['scanner']} one-minute windows")
    if s.get("alerts_src"):
        tags.append("src:attack-alerts"); say.append("src triggered Suricata " + ", ".join(f"{c} x{n}" for c, n in
                                                     sorted(s["alerts_src"].items(), key=lambda kv: -kv[1])[:2]))
    if s.get("beacons"):
        b = s["beacons"][0]; tags.append("src:beacons")
        say.append(f"src beacons to {b[0]}:{b[1]} every {b[2]}s ({b[3]} conns" + (f", +{len(s['beacons']) - 1} more targets)" if len(s["beacons"]) > 1 else ")"))
    if s.get("long"):
        tags.append("src:long-sessions"); say.append(f"src has {len(s['long'])} sessions >= 10 min (longest {s['long'][0][2]}s to {s['long'][0][0]}:{s['long'][0][1]})")
    if d.get("beacon_targets"):
        tags.append("dst:beacon-target"); say.append(f"dst is contacted on a regular beacon schedule by {d['beacon_targets']} hosts")
    if d.get("alerts_dst"):
        tags.append("dst:attacked"); say.append("dst was the target of Suricata " + ", ".join(f"{c} x{n}" for c, n in
                                                sorted(d["alerts_dst"].items(), key=lambda kv: -kv[1])[:2]))
    if tags:
        r["sig"] = json.dumps([json.loads(r["sig"]), tags]); r["text"] = r["text"] + " || day context: " + "; ".join(say)
    return r
# ---- signature table ----
files = sorted(glob.glob(os.path.join(out, "events", "*.jsonl.gz")))
GROUPS = None
if args.coarsen:
    import sys
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from events_lib import coarsen, enum_groups
    GROUPS = enum_groups((json.loads(json.loads(l)["sig"]), json.loads(l).get("src") or "")
                         for f in files for l in gzip.open(f, "rt"))
    print(f"coarsening {len(GROUPS)} HTTP enumeration groups (source, method, UA)", flush=True)


def prep(r):
    """Per-event signature rewrites, in order: S2 coarsening, then day context (which wraps the signature)."""
    if GROUPS is not None and r["type"] == "HTTP":
        r["sig"] = json.dumps(coarsen(json.loads(r["sig"]), r.get("src") or "", GROUPS))
    if args.context:
        r = with_context(r)
    return r


sigs = {}
n_ev = 0
for f in files:
    for line in gzip.open(f, "rt"):
        r = prep(json.loads(line)); n_ev += 1
        s = sigs.setdefault(r["sig"], {"type": r["type"], "n": 0, "hosts": set(), "first": r["ts"], "last": r["ts"], "ex": ""})
        s["n"] += 1; s["hosts"].add(r["src"]); s["first"] = min(s["first"], r["ts"]); s["last"] = max(s["last"], r["ts"])
        if len(r["text"]) > len(s["ex"]):  # longest example tends to carry the most signal (e.g. full tunnel query)
            s["ex"] = r["text"]
T["sigs"] = time.time()
print(f"{n_ev} events in {len(files)} files -> {len(sigs)} distinct signatures ({T['sigs']-T['start']:.0f}s)", flush=True)

# ---- verdicts (resumable) ----
VARIANT = args.menu + ("-fs" if args.fewshot else "") + ("-ctx" if args.context else "")
SHOTS = [[e["text"], "yes" if e["attack"] else "no"] for e in json.load(open(args.fewshot))] if args.fewshot else []
vdir = os.path.join(out, "verdicts", args.model.split("/")[-1].lower(), *([] if VARIANT == "D" else [VARIANT]))  # D = legacy path
os.makedirs(vdir, exist_ok=True)  # per model
vpath = os.path.join(vdir, "verdicts.jsonl")
verdict, unscored = {}, set()
for vp in [f for f in [vpath] + sorted(glob.glob(os.path.join(vdir, "verdicts-*.jsonl"))) if os.path.exists(f)]:  # + follow_classify.py output per Mac
    for l in open(vp):
        v = json.loads(l)
        if v["p"] is None:  # the model gave no usable answer (V6 A3): kept out of the verdicts, reported as unscored
            unscored.add(v["sig"]); continue
        verdict[v["sig"]] = max(v["p"], verdict.get(v["sig"], -1))  # seen on several Macs: keep max
unscored -= set(verdict)
todo = [k for k in sigs if k not in verdict and k not in unscored]
if args.min_events > 1:
    todo = [k for k in todo if sigs[k]["n"] >= args.min_events]
if args.max_sigs and len(todo) > args.max_sigs:
    todo.sort(key=lambda k: -sigs[k]["n"])  # triage by prevalence: classify the highest-volume signatures first
    todo = todo[:args.max_sigs]
if args.min_events > 1 or args.max_sigs:
    covered = sum(sigs[k]["n"] for k in todo) + sum(sigs[k]["n"] for k in verdict if k in sigs)
    print(f"triage filter (min-events={args.min_events}, max-sigs={args.max_sigs or 'none'}): {len(todo)} of "
          f"{len(sigs)} signatures selected (classified set covers {covered}/{n_ev} = {100*covered/n_ev:.1f}% of "
          f"events; high-cardinality tail left to behavioural triage)", flush=True)
print(f"{len(verdict)} verdicts already on disk, {len(todo)} to classify on {len(args.urls.split(','))} classifiers", flush=True)
q = queue.Queue()
for i in range(0, len(todo), 50):
    q.put(todo[i:i + 50])
lock, t0, done = threading.Lock(), time.time(), [0]
vf = open(vpath, "a")


def worker(url):
    while True:
        try:
            batch = q.get_nowait()
        except queue.Empty:
            return
        body = json.dumps({"question": args.question, "options": None, "menu": args.menu, "examples": SHOTS, "texts": [sigs[k]["ex"] for k in batch]}).encode()
        for attempt in range(60):  # ~10 min with the 10 s sleep: rides out a classifier restart
            try:
                with urllib.request.urlopen(urllib.request.Request(url + "/classify", body, {"Content-Type": "application/json"}), timeout=args.timeout) as r:
                    d = json.load(r)
                if d.get("model", args.model) != args.model:
                    print(f"!! {url} serves {d['model']}, expected {args.model}: stopping", flush=True); os._exit(1)
                res = d["results"]
                break
            except Exception as e:
                print(f"!! {url}: {e} (retry {attempt + 1})", flush=True); time.sleep(10)
        else:
            q.put(batch); return  # give the batch back; another worker (or a rerun) picks it up
        with lock:
            for k, rr in zip(batch, res):
                if not rr["probs"]:
                    unscored.add(k); vf.write(json.dumps({"sig": k, "p": None}) + "\n"); continue
                verdict[k] = rr["probs"]["yes"]
                vf.write(json.dumps({"sig": k, "p": verdict[k]}) + "\n")
            vf.flush(); done[0] += len(batch)
            el = time.time() - t0
            print(f"classified {done[0]}/{len(todo)} signatures ({done[0]/el:.1f}/s, ~{(len(todo)-done[0])/(done[0]/el)/60:.0f} min left)", flush=True)


ths = [threading.Thread(target=worker, args=(u,)) for u in args.urls.split(",")]
[t.start() for t in ths]; [t.join() for t in ths]
T["classified"] = time.time()
missing = [k for k in sigs if k not in verdict]
if missing:
    print(f"{len(missing)} signatures still unclassified - rerun to finish", flush=True)

# ---- source context: the LLM sees one event at a time, so a successful SSH login from the host that just ran gobuster
# scores 0.13. Lift every signature from a source that did something clearly bad (p >= 0.9) that day.
# ponytail: whole-day max (fine for a retrospective dataset); live.sh would need "seen so far" instead.
T["ctx0"] = time.time()
src_hi = collections.defaultdict(list)
for k, s in sigs.items():
    if verdict.get(k, 0) >= 0.9 and s["type"] != "WEIRD":  # WEIRD's src is often the team's own server (bad_HTTP_request)
        for h in s["hosts"]:
            src_hi[h].append(verdict[k])
src_max = {h: max(v) for h, v in src_hi.items() if len(v) >= args.src_min}
ctx_ev = lambda r: max(verdict.get(r["sig"]) or 0, args.src_weight * src_max.get(r["src"], 0))
ctx = {k: max(verdict.get(k) or 0, args.src_weight * max((src_max.get(h, 0) for h in s["hosts"]), default=0))
       for k, s in sigs.items()}
T["ctx"] = time.time()

# ---- dataset ----
CAL = None
if args.calibration:
    import sys
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from calibrate import load_calibrator
    CAL = load_calibrator(args.calibration)
with gzip.open(os.path.join(ds, "events.jsonl.gz"), "wt") as g:
    for f in files:
        for line in gzip.open(f, "rt"):
            r = prep(json.loads(line))
            r["p_malicious"] = verdict.get(r["sig"]); r["p_context"] = round(ctx_ev(r), 4); r["time"] = iso(r["ts"])
            if CAL and r["p_malicious"] is not None:
                r["p_calibrated"] = round(CAL(r["p_malicious"]), 4)
            g.write(json.dumps(r) + "\n")
rank = sorted(sigs.items(), key=lambda kv: -(verdict.get(kv[0]) or -1))
with open(os.path.join(ds, "signatures.csv"), "w", newline="") as c:
    w = csv.writer(c)
    w.writerow(["p_malicious", "p_context", "type", "signature", "events", "source_hosts", "first_seen", "last_seen", "example"]
               + (["p_calibrated"] if CAL else []))
    for k, s in rank:
        w.writerow([f"{verdict[k]:.4f}" if k in verdict else "", f"{ctx[k]:.4f}", s["type"], k, s["n"], len(s["hosts"]), iso(s["first"]), iso(s["last"]), s["ex"]]
                   + ([f"{CAL(verdict[k]):.4f}" if k in verdict else ""] if CAL else []))
p_all = [verdict[k] for k in sigs if k in verdict]
with open(os.path.join(ds, "findings.md"), "w") as md:
    md.write(f"# Findings: {os.path.basename(out)}\n\n{n_ev} events, {len(sigs)} signatures, {len(files)} pcap files. "
             f"Model {args.model}. Ranked by p(malicious); probabilities are uncalibrated, use them for ordering.\n\n")
    def group(k):  # what a human would call "one finding"
        g = json.loads(k); t = g[0]
        if t == "HTTP" and g[1] == "PRI": return f"cleartext HTTP/2 (h2c) prefaces to port {g[2]}"
        if t == "HTTP": return f"HTTP from user-agent `{((g[3] if len(g) > 3 else None) or '(none)')[:60]}`"
        if t == "DNS": return f"DNS queries for *.{g[1]}"
        if t == "CONN": return f"{g[1]}s (all sources)" if g[1] != "normal" else "ordinary connection summaries"
        if t == "PROTO-MISMATCH": return f"{g[1]} protocol mismatch to {g[2]}"
        return f"{t} {g[1] if len(g) > 1 else ''}"
    G = collections.defaultdict(lambda: {"sigs": 0, "events": 0, "hi": 0, "max": 0.0, "hosts": set()})
    for k, s in sigs.items():
        if k in verdict:
            x = G[group(k)]; p_ = verdict[k]
            x["sigs"] += 1; x["events"] += s["n"]; x["hi"] += p_ >= 0.8; x["max"] = max(x["max"], p_); x["hosts"] |= s["hosts"]
    md.write("## Grouped findings (signatures scored >= 0.8, grouped by tool / domain / account / scan type)\n\n"
             "| finding | signatures | events | >= 0.8 | max p | source hosts |\n|---|---|---|---|---|---|\n")
    for name, x in sorted(G.items(), key=lambda kv: (-kv[1]["max"], -kv[1]["events"]))[:60]:  # most confident first
        if x["hi"]:
            md.write(f"| {name} | {x['sigs']} | {x['events']} | {x['hi']} | {x['max']:.2f} | {len(x['hosts'])} |\n")
    lifted = sorted((k for k in sigs if (verdict.get(k) or 0) < 0.5 and ctx[k] >= 0.5), key=lambda k: (-ctx[k], sigs[k]["n"]))
    md.write(f"\n## Lifted by source context ({len(lifted)} signatures the model scored < 0.5, from sources that also did "
             f"something scored >= 0.9)\n\n| p | p_context | type | example |\n|---|---|---|---|\n")
    for k in sorted(lifted, key=lambda k: (sigs[k]["type"] == "HTTP", -ctx[k]))[:50]:  # non-HTTP first: logins, RPC, auth
        md.write(f"| {verdict.get(k, 0):.2f} | {ctx[k]:.2f} | {sigs[k]['type']} | `{sigs[k]['ex'][:160]}` |\n")
    md.write("\n## Top 100 individual signatures\n\n")
    md.write("| p | type | signature | events | hosts | first seen | last seen |\n|---|---|---|---|---|---|---|\n")
    for k, s in rank[:100]:
        md.write(f"| {verdict.get(k, 0):.2f} | {s['type']} | `{k[:90]}` | {s['n']} | {len(s['hosts'])} | {iso(s['first'])[11:]} | {iso(s['last'])[11:]} |\n")
    md.write("\n## Examples of the top 25\n\n")
    for k, s in rank[:25]:
        md.write(f"- **{verdict.get(k, 0):.2f}** `{s['ex'][:300]}`\n")
with open(os.path.join(ds, "README.md"), "w") as rd:
    rd.write(f"""# WRCCDC {os.path.basename(out)} - LLM-triaged network events

Made by day_ingest.py + day_classify.py (mac-cluster). Pipeline: pcap -> Zeek (JSON logs) -> events (events_lib.py,
{60}s windows) -> one verdict per distinct signature from {args.model} ({args.question!r}; answer token 1/0,
p = P(1)/(P(1)+P(0)) from a single forward pass).

- events.jsonl.gz: comp, file, window_start, ts, time (UTC), type, sig, src, dst, text, p_malicious
- signatures.csv: one row per signature, sorted by p_malicious desc; example = longest event text of that signature
- p_context: max(p_malicious, {args.src_weight} x the highest p >= 0.9 from the same source host that day, if
  that host had >= {args.src_min} distinct signatures >= 0.9; Zeek WEIRD records don't count), so quiet
  follow-up activity (logins, file shares) from a host that was clearly attacking ranks with it
- findings.md: grouped findings, signatures lifted by source context, top 100 signatures + examples

Notes: {n_ev} events, {len(sigs)} signatures ({len(unscored & set(sigs))} unscored: the model gave neither answer token), median p {sorted(p_all)[len(p_all)//2] if p_all else 'n/a'}.
Scores are per signature (all events sharing a signature get its score), unlabelled and uncalibrated: rank, don't
threshold. Zeek logs (gzipped) and the original pcaps stay in zeek/ and pcap/ on the Mac that ingested each file.
""")
T["end"] = time.time()
fmt = lambda t: datetime.datetime.fromtimestamp(t).isoformat(timespec="seconds")
dur = lambda s_: f"{int(s_ // 3600)}h {int(s_ % 3600 // 60):02d}m {int(s_ % 60):02d}s"
with open(os.path.join(out, "timing-classify.jsonl"), "a") as tf:
    tf.write(json.dumps({"phase": "classify", "host": socket.gethostname(), "classifiers": len(args.urls.split(",")), "signatures": len(sigs), "new_verdicts": len(todo),
                         "events": n_ev, "copy_seconds": round(args.copy_seconds), "read_seconds": round(T["sigs"] - T["start"]),
                         "classify_seconds": round(T["classified"] - T["sigs"]), "context_seconds": round(T["ctx"] - T["ctx0"]),
                         "dataset_seconds": round(T["end"] - T["ctx"]),
                         "start": fmt(T["start"]), "end": fmt(T["end"])}) + "\n")
recs = [json.loads(l) for f_ in sorted(glob.glob(os.path.join(out, "timing-*.jsonl"))) for l in open(f_)]
ing = [r for r in recs if r["phase"] == "ingest"]
runs = [r for r in recs if r["phase"] == "classify"]
cls = runs[0]  # the original run; later records are reruns (listed separately so they don't stretch the total)
first = min([datetime.datetime.fromisoformat(r["start"]) for r in ing] or [datetime.datetime.fromtimestamp(T["start"])])
total = (datetime.datetime.fromisoformat(cls["end"]) - first).total_seconds()
with open(os.path.join(ds, "TIMING.md"), "w") as tm:
    tm.write(f"# Run timing: {os.path.basename(out)}\n\n**Total wall clock: {dur(total)}** "
             f"(first download {first.isoformat(timespec='seconds')} -> dataset written {cls['end']})\n\n"
             "| phase | where | work | duration |\n|---|---|---|---|\n")
    for r in ing:
        tm.write(f"| ingest (download+zeek+events) | {r['host']} | {r['files']} files, {r['gib']} GiB, {r['events']} events | {dur(r['seconds'])} |\n")
    for r in [r for r in recs if r["phase"] == "follow"]:
        tm.write(f"| classify as pcaps land (follower) | {r['host']} | {r['classified']} signatures"
                 f"{' (' + r['note'] + ')' if r.get('note') else ''} | {dur(r['seconds'])} |\n")
    h = cls.get("host", "mac1")  # older records (Mac cluster) have no host/classifier count
    if cls.get("copy_seconds"):
        tm.write(f"| gather events onto {h} | {cls.get('gather', 'Mac-to-Mac over Thunderbolt')} | | {dur(cls['copy_seconds'])} |\n")
    tm.write(f"| read events + signatures | {h} | {cls['events']} events -> {cls['signatures']} signatures | {dur(cls['read_seconds'])} |\n"
             f"| classify leftovers (LLM) | {h}, {cls.get('classifiers', 3)} classifier URL(s) | {cls['new_verdicts']} signatures | {dur(cls['classify_seconds'])} |\n"
             f"| write dataset | {h} | | {dur(cls['dataset_seconds'])} |\n")
    if runs[1:]:
        tm.write("\n## Reruns (verdicts reused; only new signatures go to the LLM)\n\n"
                 "| started | gather | read | LLM (new signatures) | source context | write dataset | total |\n|---|---|---|---|---|---|---|\n")
        for r in runs[1:]:
            tm.write(f"| {r['start']} | {dur(r['copy_seconds'])} | {dur(r['read_seconds'])} | {dur(r['classify_seconds'])} "
                     f"({r['new_verdicts']}) | {dur(r.get('context_seconds', 0))} | {dur(r['dataset_seconds'])} | "
                     f"{dur(r['copy_seconds'] + (datetime.datetime.fromisoformat(r['end']) - datetime.datetime.fromisoformat(r['start'])).total_seconds())} |\n")
print(f"dataset written to {ds}\n" + open(os.path.join(ds, "TIMING.md")).read(), flush=True)
