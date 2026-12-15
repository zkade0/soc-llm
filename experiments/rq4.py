#!/usr/bin/env python3
"""RQ4 (docs/RQ4-PREREG.md): at what ingestion rate does real-time triage stop keeping up? A load test that replays
inv5's real event stream at fixed rates and measures how many events get a verdict within the 5-second budget.

  ./rq4.py --local http://<mac>:8097 [--rates 25,50,...]   # one Mac (qclassd), the production local path
  ./rq4.py --cloud [--rates 10,25,50,100]                    # the cloud reasoning model (capped number of calls)
  ./rq4.py --eval                                            # table + the pre-registered thresholds -> docs/RQ4-RESULTS.txt

Model of the pipeline (as stream.py): every event has a signature; a signature seen before reuses its cached verdict
at once; a new one is queued for the model, and every event carrying it waits for that verdict. The cache starts
warm with every signature seen in inv5 before the replayed slice (a live system would already know them). Events
arrive at exactly `rate` per second (time-compressed replay of a busy mid-day slice, same slice for every rate).
An event is LATE if its verdict comes more than --budget seconds after it arrived; anything still waiting when the
run ends (after a grace period) counts as late."""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import argparse, gzip, json, os, queue, sys, threading, time, urllib.request

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
QUESTION = ("Is this network event likely malicious or attacker activity (for example scanning, brute force, "
            "exploitation, command-and-control, lateral movement, or data exfiltration)?")  # = day_classify.py
OUT = os.environ.get("RQ4_OUT") or os.path.join(HERE, "datasets", "v8", "rq4")


def load_stream(base, start_frac=0.5, n_max=200_000):
    """Pass 1: timestamps -> slice start (start_frac through the day's events, by time). Pass 2: the slice's events
    (ts order) and the warm cache = every signature seen before the slice."""
    p = os.path.join(base, "invitationals5", "events.jsonl.gz")
    ts = sorted(json.loads(l)["ts"] for l in gzip.open(p, "rt"))
    t0 = ts[int(start_frac * len(ts))]
    known, sl = set(), []
    for l in gzip.open(p, "rt"):
        e = json.loads(l)
        if e["ts"] < t0:
            known.add(e["sig"])
        else:
            sl.append((e["ts"], e["sig"], e["text"]))
    sl.sort(key=lambda x: x[0])
    return t0, known, sl[:n_max]


def run(rate, duration, ask_batch, workers, batch, budget, grace, known, events, max_calls=None):
    """Replay `events` at `rate`/s for `duration` s; `workers` threads each call ask_batch(list of texts)."""
    n = min(len(events), int(rate * duration))
    arrive = [0.0] * n; done = [None] * n
    cache = set(known); pending = {}  # sig -> [event indices waiting]
    q = queue.Queue(); lock = threading.Lock()
    stats = {"calls": 0, "new_sigs": 0, "capped": 0, "errors": 0}
    stop = threading.Event()

    def worker():
        while not (stop.is_set() and q.empty()):
            try:
                first = q.get(timeout=0.05)
            except queue.Empty:
                continue
            sigs = [first]
            while len(sigs) < batch:
                try:
                    sigs.append(q.get_nowait())
                except queue.Empty:
                    break
            with lock:
                if max_calls is not None and stats["calls"] >= max_calls:
                    stats["capped"] += len(sigs); continue          # their waiters stay late
                stats["calls"] += 1
                texts = [events[pending[s][0]][2] for s in sigs]
            try:
                ask_batch(texts)
            except Exception:
                with lock:
                    stats["errors"] += 1
                continue
            t = time.time()
            with lock:
                for s in sigs:
                    for i in pending.pop(s, []):
                        done[i] = t
                    cache.add(s)

    ts = [threading.Thread(target=worker, daemon=True) for _ in range(workers)]
    for t in ts:
        t.start()
    start = time.time()
    i = 0
    while i < n:                                     # release every event that is due, in 5 ms ticks
        now = time.time() - start
        due = min(n, int(now * rate) + 1)
        with lock:
            for k in range(i, due):
                arrive[k] = start + k / rate
                sig = events[k][1]
                if sig in cache:
                    done[k] = arrive[k]
                elif sig in pending:
                    pending[sig].append(k)
                else:
                    pending[sig] = [k]; stats["new_sigs"] += 1; q.put(sig)
        i = due
        time.sleep(0.005)
    t_end = time.time()
    while time.time() - t_end < grace and (not q.empty() or pending):
        time.sleep(0.1)
    stop.set()
    with lock:
        backlog = len(pending)
    lat = [(d - a) if d is not None else float("inf") for a, d in zip(arrive, done)]
    waited = sorted(x for x, e in zip(lat, events[:n]) if x > 0)
    late = sum(1 for x in lat if x > budget)
    pct = lambda v, q_: v[min(len(v) - 1, int(q_ * len(v)))] if v else 0.0
    return {"rate": rate, "duration": duration, "events": n, "new_sigs": stats["new_sigs"], "calls": stats["calls"],
            "capped": stats["capped"], "errors": stats["errors"], "late": late, "late_pct": round(100 * late / n, 3),
            "waited": len(waited),
            "late_of_waited_pct": round(100 * sum(1 for x in waited if x > budget) / len(waited), 2) if waited else 0.0,
            "p50_wait": round(pct(waited, 0.5), 2), "p95_wait": round(pct(waited, 0.95), 2),
            "backlog_at_end": backlog, "new_sig_rate": round(stats["new_sigs"] / duration, 2),
            "wall_s": round(time.time() - start, 1)}


def local_asker(url, timeout=120):
    def ask(texts):
        body = json.dumps({"question": QUESTION, "options": None, "menu": "D", "texts": texts}).encode()
        req = urllib.request.Request(url + "/classify", body, {"Content-Type": "application/json"})
        r = json.load(urllib.request.urlopen(req, timeout=timeout))
        if "error" in r:
            raise RuntimeError(r["error"])
        return r
    return ask


def cloud_asker(mock_url=None, provider="opencode-go"):
    if mock_url:
        return local_asker(mock_url, timeout=300)
    import cloud_adjudicate as ca                     # reads .env (OPENCODE_ / OPENROUTER_API_KEY); never printed
    url, kid, model = ca.PROVIDERS[provider]
    k = ca.key(kid)
    return lambda texts: [ca.ask(t, k, url, model, timeout=180) for t in texts]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default=os.path.join(HERE, "datasets"))
    ap.add_argument("--local"); ap.add_argument("--cloud", action="store_true"); ap.add_argument("--cloud-mock")
    ap.add_argument("--provider", default="opencode-go", help="cloud provider in cloud_adjudicate.PROVIDERS")
    ap.add_argument("--rates"); ap.add_argument("--duration", type=float)
    ap.add_argument("--budget", type=float, default=5.0); ap.add_argument("--grace", type=float, default=30.0)
    ap.add_argument("--eval", action="store_true")
    ap.add_argument("--out", default=os.path.join(HERE, "docs", "RQ4-RESULTS.txt"))
    a = ap.parse_args()
    if a.eval:
        return evaluate(a.out, a.budget)
    if not (a.local or a.cloud):
        return ap.print_help()
    os.makedirs(OUT, exist_ok=True)
    print("loading inv5's event stream ...", flush=True)
    t0, known, events = load_stream(a.base)
    print(f"slice starts {time.strftime('%H:%M', time.gmtime(t0))} UTC; warm cache {len(known):,} signatures; "
          f"{len(events):,} slice events available", flush=True)
    if a.local:
        arm, ask = "local", local_asker(a.local.rstrip("/"))
        rates = [float(x) for x in (a.rates or "25,50,100,200,400,800,1600").split(",")]
        workers, batch, dur, cap = 1, 8, a.duration or 90, None   # one Mac: qclassd runs one forward pass at a time
    else:
        arm, ask = "cloud", cloud_asker(a.cloud_mock, a.provider)
        rates = [float(x) for x in (a.rates or "10,25,50,100").split(",")]
        workers, batch, dur, cap = 8, 1, a.duration or 60, 150     # 8 concurrent calls; <= 150 calls per rate
    try:                                              # preflight: one real call, so a dead key fails loudly up front
        ask([events[0][2]])
    except Exception as e:
        sys.exit(f"preflight call failed ({type(e).__name__}: {str(e)[:120]}); not running")
    for r in rates:
        res = run(r, dur, ask, workers, batch, a.budget, a.grace, known, events, cap)
        if res["errors"]:
            print(f"  WARNING: {res['errors']} of {res['calls']} calls FAILED at {r:g} ev/s — this run is not valid", flush=True)
        res.update({"arm": arm, "provider": a.provider if arm == "cloud" else None, "budget": a.budget, "workers": workers, "batch": batch,
                    "slice_start": t0, "warm_cache": len(known)})
        json.dump(res, open(os.path.join(OUT, f"{arm}_{int(r)}.json"), "w"), indent=1)
        print(f"{arm} {r:>6.0f} ev/s: {res['events']:>7,} events, {res['new_sigs']:>5} new sigs "
              f"({res['new_sig_rate']}/s), {res['calls']} calls, late {res['late_pct']} %, "
              f"wait p50 {res['p50_wait']} s p95 {res['p95_wait']} s, backlog {res['backlog_at_end']}", flush=True)


def evaluate(out_txt, budget):
    rows = [json.load(open(os.path.join(OUT, f))) for f in sorted(os.listdir(OUT)) if f.endswith(".json")] \
        if os.path.isdir(OUT) else []
    lines = []
    say = lambda s="": (print(s), lines.append(s))
    say(f"== RQ4 load test: inv5 events replayed at fixed rates; budget {budget:g} s per verdict ==")
    for arm in ("local", "cloud"):
        rr = sorted((r for r in rows if r["arm"] == arm), key=lambda r: r["rate"])
        if not rr:
            continue
        say(f"\n  {arm} ({rr[0]['workers']} worker(s), batch {rr[0]['batch']}):")
        say(f"  {'ev/s':>7}{'events':>9}{'new sigs/s':>11}{'calls':>7}{'late %':>8}{'late % of waiting':>18}{'p50 wait':>9}{'p95 wait':>9}{'backlog':>8}{'capped':>7}")
        for r in rr:
            say(f"  {r['rate']:>7.0f}{r['events']:>9,}{r['new_sig_rate']:>11}{r['calls']:>7}{r['late_pct']:>8.2f}{r.get('late_of_waited_pct', 0):>18.2f}"
                f"{r['p50_wait']:>9}{r['p95_wait']:>9}{r['backlog_at_end']:>8}{r['capped']:>7}")
        ok = [r["rate"] for r in rr if r["late_pct"] <= 1.0]
        bad = [r["rate"] for r in rr if r["late_pct"] > 1.0]
        say(f"  PRIMARY: highest tested rate with <= 1 % of events late: {max(ok) if ok else 'none'} ev/s; "
            f"lowest rate above it: {min(bad) if bad else 'none tested'}")
    with open(out_txt, "w") as f:
        f.write("\n".join(lines) + "\n")
    print(f"\n-> {out_txt}")


if __name__ == "__main__":
    sys.exit(main())
