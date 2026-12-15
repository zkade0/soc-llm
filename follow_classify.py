#!/usr/bin/env python3
"""Runs next to day_ingest.py on each Mac: as each pcap's events file appears, classify every signature this Mac
hasn't seen yet. Verdicts go to OUT/verdicts/<model>/verdicts-<host>.jsonl (one cache per model: a different model
never reuses another's answers); day_classify.py merges all Macs' files at the end.

Work sharing: --urls lists every Mac's classifier (this Mac + the others over Thunderbolt). One reader thread keeps
pulling new signatures from all available files into a single queue (no waiting between files); WORKERS threads per
classifier take small batches from it, so every GPU always has the next batch waiting. Every Mac's follower sends
to every GPU, so a Mac that has finished its own files automatically spends its GPU on the others' backlogs.
Restart-safe: verdicts already on disk are skipped.
  follow_classify.py --out ~/wrccdc/invitationals5 --urls http://127.0.0.1:8097,http://10.0.13.1:8097,...
Stops once ingest.log says INGEST DONE, every events file has been read, and the queue is empty."""
import argparse, datetime, glob, gzip, json, os, queue, socket, threading, time, urllib.request

a = argparse.ArgumentParser()
a.add_argument("--out", required=True)
a.add_argument("--urls", "--url", default="http://127.0.0.1:8097", help="comma-separated classifier URLs")
a.add_argument("--menu", choices=["D", "W"], default="D", help="answer menu (docs/FAIRNESS-PLAN.md): D = 1/0, W = yes/no")
a.add_argument("--fewshot", help="few-shot examples JSON (fewshot-inv5.json); part of the cache key")
a.add_argument("--model", default="mlx-community/Qwen3.5-4B-4bit", help="what the classifiers must be serving")
a.add_argument("--batch", type=int, default=20, help="signatures per request (small = GPUs stay evenly busy)")
a.add_argument("--workers", type=int, default=2, help="concurrent requests per classifier (keeps its queue fed)")
a.add_argument("--question", default="Is this network event likely malicious or attacker activity (for example scanning, "
               "brute force, exploitation, command-and-control, lateral movement, or data exfiltration)?")
args = a.parse_args()
out = os.path.expanduser(args.out)
VARIANT = args.menu + ("-fs" if args.fewshot else "")
SHOTS = [[e["text"], "yes" if e["attack"] else "no"] for e in json.load(open(args.fewshot))] if args.fewshot else []
vdir = os.path.join(out, "verdicts", args.model.split("/")[-1].lower(), *([] if VARIANT == "D" else [VARIANT]))  # D = legacy path
os.makedirs(vdir, exist_ok=True)
vpath = os.path.join(vdir, f"verdicts-{socket.gethostname()}.jsonl")
verdict = {}
if os.path.exists(vpath):  # resumable
    for l in open(vpath):
        v = json.loads(l); verdict[v["sig"]] = v["p"]
URLS = args.urls.split(",")
work = queue.Queue()
lock = threading.Lock()
pending = set()  # queued or in flight, so a signature appearing in several files is only queued once
stats = {"read": 0, "classified": 0, "per_url": {u: 0 for u in URLS}, "reader_done": False, "t0": time.time()}
vf = open(vpath, "a")


def reader():
    read = set()
    while True:
        ingest_done = os.path.exists(os.path.join(out, "ingest.log")) and "INGEST DONE" in open(os.path.join(out, "ingest.log")).read()
        new_files = sorted(set(glob.glob(os.path.join(out, "events", "*.jsonl.gz"))) - read)
        for f in new_files:
            ex = {}
            for line in gzip.open(f, "rt"):
                r = json.loads(line)
                k = r["sig"]
                if k not in verdict and k not in pending and len(r["text"]) > len(ex.get(k, "")):
                    ex[k] = r["text"]  # longest example of each new signature in this file
            items = list(ex.items())
            with lock:
                pending.update(ex)
            for i in range(0, len(items), args.batch):
                work.put(items[i:i + args.batch])
            read.add(f); stats["read"] = len(read)
        if ingest_done and not new_files:
            stats["reader_done"] = True
            return
        if not new_files:
            time.sleep(15)


def worker(url):
    while True:
        try:
            batch = work.get(timeout=5)
        except queue.Empty:
            if stats["reader_done"] and work.empty():
                return
            continue
        body = json.dumps({"question": args.question, "options": None, "menu": args.menu, "examples": SHOTS, "texts": [t for _, t in batch]}).encode()
        for attempt in range(40):  # ~10 min: rides out a classifier restart (e.g. a GPU reset) instead of giving up
            try:
                with urllib.request.urlopen(urllib.request.Request(url + "/classify", body,
                                                                   {"Content-Type": "application/json"}), timeout=900) as r:
                    d = json.load(r)
                if d.get("model", args.model) != args.model:  # never mix models in one cache
                    print(f"!! {url} serves {d['model']}, expected {args.model}: retiring it", flush=True)
                    work.put(batch); return
                res = d["results"]
                break
            except Exception as e:
                print(f"!! {url}: {e} (retry {attempt + 1})", flush=True); time.sleep(15)
        else:
            work.put(batch)  # give it back to the other classifiers and retire this worker
            print(f"!! giving up on {url}", flush=True); return
        with lock:
            for (k, _), rr in zip(batch, res):
                verdict[k] = rr["probs"]["yes"] if rr["probs"] else None; pending.discard(k)  # None = unscored
                vf.write(json.dumps({"sig": k, "p": verdict[k]}) + "\n")
            vf.flush(); stats["classified"] += len(batch); stats["per_url"][url] += len(batch)


ths = [threading.Thread(target=reader, daemon=True)] + \
      [threading.Thread(target=worker, args=(u,)) for u in URLS for _ in range(args.workers)]
[t.start() for t in ths]
while any(t.is_alive() for t in ths[1:]):
    time.sleep(30)
    el = time.time() - stats["t0"]
    print(f"files read {stats['read']}, queue {work.qsize() * args.batch}, {len(verdict)} verdicts, "
          f"{stats['classified']} classified ({stats['classified']/el:.1f}/s) " +
          " ".join(f"{u.split('//')[1].split(':')[0]}={n}" for u, n in stats["per_url"].items()), flush=True)
if not work.empty():
    raise SystemExit("classifiers unreachable, backlog left: rerun to finish")
el = time.time() - stats["t0"]
iso = lambda t: datetime.datetime.fromtimestamp(t).isoformat(timespec="seconds")
with open(os.path.join(out, f"timing-follow-{socket.gethostname()}.jsonl"), "a") as tf:  # picked up by TIMING.md
    tf.write(json.dumps({"phase": "follow", "host": socket.gethostname(), "classified": stats["classified"],
                         "per_classifier": stats["per_url"], "start": iso(stats["t0"]), "end": iso(time.time()),
                         "seconds": round(el)}) + "\n")
print(f"FOLLOW DONE: {stats['read']} files, {len(verdict)} verdicts in {el/60:.1f} min", flush=True)
