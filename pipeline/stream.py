#!/usr/bin/env python3
"""Real-time triage: tail Zeek JSON logs as they are written, turn each window of new records into events, and only
send *new* event signatures to the classifiers (qclassd on mac1-3). Repeats reuse the cached verdict, which is what
lets ~8 classifications/s keep up with ~300 raw events/s.

  stream.py LOGDIR --start WALLCLOCK [--window 5] [--threshold 0.8] [--urls ...]
--start (when the zeek --pseudo-realtime replay began) maps packet time to wall-clock time, so each alert reports
latency = alert time - when the traffic happened. Alerts go to stdout and LOGDIR/alerts.jsonl. Stdlib only.
"""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import argparse, collections, glob, json, os, queue, re, sys, threading, time, urllib.request

a = argparse.ArgumentParser()
a.add_argument("logdir")
a.add_argument("--start", type=float, help="wall-clock time the replay started")
a.add_argument("--window", type=float, default=5)
a.add_argument("--threshold", type=float, default=0.8)
a.add_argument("--duration", type=float, default=0, help="stop after N seconds (0 = run until Ctrl-C)")
a.add_argument("--urls", default="http://127.0.0.1:8097,http://10.0.12.2:8097,http://10.0.13.3:8097")
a.add_argument("--question", default="Is this network event likely malicious or attacker activity (for example scanning, "
               "brute force, exploitation, command-and-control, lateral movement, or data exfiltration)?")
args = a.parse_args()

offset = None  # wall = packet_ts + offset; set from the first records zeek writes (a capture's first packet
# can carry a bogus timestamp - WRCCDC inv6 .pcap500's is ~242 days early), so latency is slightly underestimated

# ---------- tail every *.log in the directory ----------
pos = {}


def new_records():
    out = collections.defaultdict(list)
    for p in glob.glob(os.path.join(args.logdir, "*.log")):
        name = os.path.basename(p)[:-4]
        with open(p) as f:
            f.seek(pos.get(p, 0))
            data = f.read()
        end = data.rfind("\n") + 1  # only complete lines
        pos[p] = pos.get(p, 0) + len(data[:end].encode())
        out[name] += [json.loads(l) for l in data[:end].splitlines() if l.startswith("{")]
    return out


from events_lib import events as _events, priority


def events(recs):
    return _events(recs, args.window)


# ---------- classifier workers (one per Mac), verdict cache ----------
cache, pending, counts = {}, set(), collections.Counter()
q, lock, seq = queue.PriorityQueue(), threading.Lock(), [0]
stats = {"classified": 0, "alerts": 0, "lat": []}
alerts_f = open(os.path.join(args.logdir, "alerts.jsonl"), "a")


def worker(url):
    while True:
        batch = [q.get()[2]]
        while len(batch) < 8 and not q.empty():  # small batches cut HTTP overhead; server still runs them one by one
            batch.append(q.get_nowait()[2])
        body = json.dumps({"question": args.question, "options": None, "texts": [b[1][:600] for b in batch]}).encode()
        try:
            with urllib.request.urlopen(urllib.request.Request(url + "/classify", body, {"Content-Type": "application/json"}), timeout=120) as r:
                res = json.load(r)["results"]
        except Exception as e:
            print(f"!! {url}: {e}", file=sys.stderr); [put(b) for b in batch]; time.sleep(2); continue
        now = time.time()
        for (sig, text, ts), rr in zip(batch, res):
            p = rr["probs"]["yes"]
            with lock:
                cache[sig] = p; pending.discard(sig); stats["classified"] += 1
                if p >= args.threshold:
                    lat = now - (ts + offset) if offset is not None else float("nan")
                    stats["alerts"] += 1; stats["lat"].append(lat)
                    print(f"ALERT  p={p:.2f}  latency={lat:5.1f}s  [{url.split('//')[1].split(':')[0]}]  {text[:150]}", flush=True)
                    alerts_f.write(json.dumps({"p": p, "latency_s": round(lat, 2), "signature": list(map(str, sig)),
                                               "text": text, "packet_ts": ts}) + "\n"); alerts_f.flush()


def put(item):
    seq[0] += 1
    q.put((priority(item[0], item[1]), seq[0], item))


for u in args.urls.split(","):
    threading.Thread(target=worker, args=(u,), daemon=True).start()

print(f"streaming {args.logdir}: window {args.window}s, alert at p>={args.threshold}, {len(args.urls.split(','))} classifiers", flush=True)
t_start, total_ev = time.time(), 0
while not args.duration or time.time() - t_start < args.duration:
    time.sleep(args.window)
    recs = new_records()
    if offset is None and args.start:
        first = [r["ts"] for v in recs.values() for r in v if "ts" in r]
        if first:
            offset = args.start - min(first)
    ev = events(recs)
    new = 0
    with lock:
        for sig, text, ts in ev:
            counts[sig] += 1
            if sig not in cache and sig not in pending:
                pending.add(sig); put((sig, text, ts)); new += 1
        total_ev += len(ev)
        el = time.time() - t_start
        lat = sorted(stats["lat"])
        print(f"[{el:6.0f}s] window: {len(ev):5} events, {new:4} new signatures | total {total_ev} events, "
              f"{len(cache)} cached, queue {q.qsize()}, classified {stats['classified']/el:4.1f}/s, alerts {stats['alerts']}"
              + (f", alert latency p50 {lat[len(lat)//2]:.1f}s" if lat else ""), flush=True)
