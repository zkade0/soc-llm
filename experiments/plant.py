#!/usr/bin/env python3
"""Planted-attack evaluation, labels known by construction (V8-PLAN.md R4). Synthetic attacks are written as Zeek
conn.log records and planted into one event's REAL background traffic, then put through the production detectors
unchanged. Every planted instance is a guaranteed positive, so recall needs no hand labels.

Attack types x intensity (low / med / high) x placement:
  portscan    30 / 100 / 1000 ports on one team host, burst (nmap-speed) or slow (spread over 1 h)
  sweep       one service port across 10 / 30 / 100 team hosts, burst or slow
  bruteforce  20 / 200 / 2000 SSH logins to one host, burst (hydra-speed) or slow (over 2 h)
  exfil       5 / 50 / 500 MB out over 1-5 established sessions to a new external address
  flood       10 / 100 / 1000 MB of unanswered UDP to one team host
  beacon      check-ins every 300 / 60 / 30 s with sleep jitter 0-100%, for 2-4 h, to a new C2 address
  placement   fresh  = a new attacker address with nothing else (the easy case)
              hidden = inside a real team host whose own traffic is labelled normal (a compromised box: the planted
                       flows are diluted by its real traffic). exfil and beacon are always hidden: they leave a team box.
Detectors (the production code, imported):
  behaviour   flow_profile.label() on the source's whole-day profile (background + plant for hidden)
  beacon      beacon.beacon_to() on the planted (src, dst, port) series (beacon only)
  window      events_lib.conn_events() kind on each 60 s window of planted flows (port-scan / host-sweep)
  4b          the 4B verdict on those CONN-SUMMARY events: src-specific signatures (scans) are scored by qclassd
              (--llm URLS); "normal" windows share the existing verdict of their service-mix signature, exactly as in
              production. Caveat: window texts use the planted flows only (the host's own flows in that minute are not
              merged), so for hidden plants this layer is an approximation.
Precision has no ground truth on the background (it holds real red-team traffic too), so the report gives each
detector's background alarm count/rate next to recall -- an upper bound on false positives, split by netmap role.

  ./plant.py datasets/invitationals5 [--seeds 10] [--llm http://mac1.local:8097,...] [--out FILE]
  ./plant.py --summary datasets/v8/quals datasets/v8/invitationals2 ...   pool plant_results.json across events
Outputs go to datasets/v8/<event>/ (never into the event's own data directory, which holds the presentation state).
  ./plant.py --self-check"""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import argparse, array, collections, glob, gzip, json, os, random, sys, time, urllib.request
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import flow_profile as fp
from beacon import beacon_to, sleep_loop
from events_lib import conn_events
from stats_ci import boot_ci, fmt

QUESTION = ("Is this network event likely malicious or attacker activity (for example scanning, brute force, "
            "exploitation, command-and-control, lateral movement, or data exfiltration)?")  # = day_classify.py default
V8_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "datasets", "v8")  # v8 outputs live apart
WINDOW = 60
LEVELS = ("low", "med", "high")
EXPECT = {"portscan": "scan?", "sweep": "scan?", "bruteforce": None, "exfil": "exfil?", "flood": "flood/DoS?",
          "beacon": "beacon/C2?"}  # None: flow_profile has no brute-force label (the harness reports it as a gap)
PLACEMENTS = {"portscan": ("fresh", "hidden"), "sweep": ("fresh", "hidden"), "bruteforce": ("fresh", "hidden"),
              "flood": ("fresh", "hidden"), "exfil": ("hidden",), "beacon": ("hidden",)}
# conn_state mix fitted to the real nmap scanner in inv5 (10.0.31.17, 3.0M flows): 95% S0, 4% REJ; answered probes
# are SF / OTH / S1 / RSTO / RSTR in this proportion
OPEN_ST = (("SF", 45), ("OTH", 35), ("S1", 10), ("RSTO", 5), ("RSTR", 5))
COMMON = [21, 22, 23, 25, 53, 80, 88, 110, 135, 139, 143, 389, 443, 445, 636, 993, 995, 1433, 3306, 3389, 5432,
          5985, 5986, 6379, 8080, 8443, 9200]


def conn(ts, src, dst, port, state, ob=0, rb=0, dur=0.0, proto="tcp"):
    return {"ts": ts, "id.orig_h": src, "id.resp_h": dst, "id.resp_p": port, "proto": proto, "conn_state": state,
            "orig_bytes": ob, "resp_bytes": rb, "duration": dur, "_planted": True}


def probe(rnd, is_open, drop):
    if is_open:
        return rnd.choices([k for k, _ in OPEN_ST], [w for _, w in OPEN_ST])[0]
    return "S0" if drop else "REJ"


def gen(kind, level, rnd, t0, src, tgt, team_hosts):
    """Planted flows for one attack. tgt = (ip, set of open ports) of a real team host."""
    i = LEVELS.index(level)
    ip, open_ = tgt
    slow = rnd.random() < 0.5
    out = []
    if kind == "portscan":
        n = (30, 100, 1000)[i]
        pool = list(dict.fromkeys(list(open_) + COMMON + list(range(1, 1025))))
        ports = pool[:min(len(open_), n // 3)] + rnd.sample(pool[len(open_):], n - min(len(open_), n // 3))
        drop = rnd.random() < 0.8  # firewalled host: closed ports time out (S0) instead of RST (REJ); real mix ~22:1
        span = 3600 if slow else max(2, n / 100)
        for p in ports:
            out.append(conn(t0 + rnd.uniform(0, span), src, ip, p, probe(rnd, p in open_, drop), dur=rnd.uniform(0, 0.01)))
    elif kind == "sweep":
        n = (10, 30, 100)[i]
        port = rnd.choice([22, 445, 3389, 80])
        span = 3600 if slow else max(2, n / 10)
        for h, op in rnd.sample(team_hosts, min(n, len(team_hosts))):
            out.append(conn(t0 + rnd.uniform(0, span), src, h, port, probe(rnd, port in op, rnd.random() < 0.8),
                            dur=rnd.uniform(0, 0.01)))
    elif kind == "bruteforce":
        n = (20, 200, 2000)[i]
        span = 7200 if slow else n * rnd.uniform(0.3, 1.0)
        for _ in range(n):
            out.append(conn(t0 + rnd.uniform(0, span), src, ip, 22, "SF", rnd.randint(1500, 3000),
                            rnd.randint(2000, 4000), rnd.uniform(1, 4)))
    elif kind == "exfil":
        mb = (5, 50, 500)[i]
        dst, port = f"203.0.113.{rnd.randint(2, 254)}", rnd.choice([443, 8080, 4444])  # TEST-NET-3: never in real logs
        k = rnd.randint(1, 5)
        for j in range(k):
            ob = int(mb * 1e6 / k)
            out.append(conn(t0 + j * rnd.uniform(60, 600), src, dst, port, "SF", ob, int(ob * rnd.uniform(0.01, 0.05)),
                            ob / rnd.uniform(2e6, 2e7)))
    elif kind == "flood":
        mb = (10, 100, 1000)[i]
        port = rnd.choice([53, 123, 80, rnd.randint(1025, 65535)])
        tot, t = 0, t0
        while tot < mb * 1e6:
            ob = rnd.randint(50_000, 200_000); tot += ob; t += rnd.uniform(0.01, 0.2)
            out.append(conn(t, src, ip, port, "S0", ob, 0, rnd.uniform(1, 10), "udp"))
    elif kind == "beacon":
        iv = (300, 60, 30)[i]
        j = rnd.choice([0, 0.5, 1.0])
        span = rnd.uniform(7200, 14400)
        dst, port = f"198.51.100.{rnd.randint(2, 254)}", rnd.choice([80, 443, 8080])  # TEST-NET-2
        for ts in sleep_loop(t0, int(span / iv), iv, j, rnd):
            out.append(conn(ts, src, dst, port, "SF", rnd.randint(200, 600), rnd.randint(100, 2000), rnd.uniform(0.05, 1)))
    out.sort(key=lambda r: r["ts"])
    return out


def merged(d, recs):
    """The source's aggregate with planted records added, without touching the background aggregate."""
    m = {"flows": d["flows"], "dst": set(d["dst"]), "teams": set(d["teams"]), "ports": set(d["ports"]),
         "st": collections.Counter(d["st"]), "ob": d["ob"], "rb": d["rb"], "dur": array.array("d", d["dur"]),
         "series": collections.defaultdict(lambda: array.array("d"), d["series"])}
    for r in recs:
        k = (r["id.resp_h"], r["id.resp_p"])
        if k in d["series"] and m["series"][k] is d["series"][k]:
            m["series"][k] = array.array("d", d["series"][k])  # copy-on-write
        fp.add(m, r)
    return m


def windows(recs):
    by = collections.defaultdict(list)
    for r in recs:
        by[int(r["ts"] // WINDOW) * WINDOW].append(r)
    return [e for w in sorted(by) for e in conn_events(by[w], WINDOW)]


def load_background(d):
    t = time.time()
    src, hours = collections.defaultdict(fp.new_agg), collections.Counter()
    files = glob.glob(os.path.join(d, "zeek", "*", "conn.log.gz"))
    for f in files:
        for l in gzip.open(f, "rt"):
            if l.startswith("{"):
                r = json.loads(l)
                if r.get("id.orig_h"):
                    fp.add(src[r["id.orig_h"]], r)
                    if r.get("ts"):
                        hours[int(r["ts"] // 3600)] += 1
    tot = sum(hours.values())
    good = [h for h, c in hours.items() if c >= 0.002 * tot]  # CLAUDE.md: some conn.logs carry bad timestamps
    print(f"background: {len(files)} conn.logs, {tot:,} flows, {len(src):,} sources, event window "
          f"{len(good)} h ({time.time() - t:.0f} s)", flush=True)
    return src, min(good) * 3600, (max(good) + 1) * 3600


def load_verdicts(d):
    """CONN signature -> 4B verdict, from verdicts_4b.jsonl or (inv5) events.jsonl.gz."""
    v, vp, ep = {}, os.path.join(d, "verdicts_4b.jsonl"), os.path.join(d, "events.jsonl.gz")
    if not os.path.exists(vp):  # inv6 keeps day_classify.py's layout
        vp = os.path.join(d, "verdicts", "qwen3.5-4b-4bit", "verdicts.jsonl")
    if os.path.exists(vp):
        for l in open(vp):
            r = json.loads(l)
            if r["sig"].startswith('["CONN') and r.get("p") is not None:
                v[r["sig"]] = r["p"]
    elif os.path.exists(ep):
        for l in gzip.open(ep, "rt"):
            if '"CONN' in l:
                r = json.loads(l)
                if r["sig"].startswith('["CONN') and r.get("p_malicious") is not None:
                    v[r["sig"]] = r["p_malicious"]
    return v


def score(texts, urls, timeout=120):
    """4B p(yes) per text via qclassd /classify (day_classify.py's request: default question, menu D, no few-shot).
    Batches of 50, one worker thread per server; a failed batch is retried (any server) for ~10 min (CLAUDE.md:
    network blips leave half-open sockets, hence the short timeout)."""
    import queue, threading
    out, lock = {}, threading.Lock()
    todo = list(dict.fromkeys(texts))
    q = queue.Queue()
    for i in range(0, len(todo), 50):
        q.put(todo[i:i + 50])

    def worker(url):
        while True:
            try:
                batch = q.get_nowait()
            except queue.Empty:
                return
            body = json.dumps({"question": QUESTION, "options": None, "menu": "D", "examples": [], "texts": batch}).encode()
            for attempt in range(60):
                try:
                    req = urllib.request.Request(url + "/classify", body, {"Content-Type": "application/json"})
                    with urllib.request.urlopen(req, timeout=timeout) as r:
                        res = json.load(r)["results"]
                    break
                except Exception as e:
                    print(f"!! {url}: {e} (retry {attempt + 1})", flush=True); time.sleep(10)
            else:
                q.put(batch); return  # give it back to another server
            with lock:
                for t, rr in zip(batch, res):
                    out[t] = rr["probs"]["yes"] if rr["probs"] else None

    ths = [threading.Thread(target=worker, args=(u,)) for u in urls.split(",")]
    [t.start() for t in ths]; [t.join() for t in ths]
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dir", nargs="?")
    ap.add_argument("--seeds", type=int, default=10, help="instances per (type, level, placement)")
    ap.add_argument("--seed-offset", type=int, default=0, help="first seed (R4 used 0-9; fresh test sets use 100+)")
    ap.add_argument("--save-flows", help="also write every plant's flows (jsonl: plant index -> compact flow rows)")
    ap.add_argument("--llm", help="comma list of qclassd URLs; omit to skip scoring src-specific CONN signatures")
    ap.add_argument("--out", help="JSON results (default datasets/v8/<event>/plant_results.json)")
    ap.add_argument("--self-check", action="store_true")
    ap.add_argument("--summary", nargs="+", metavar="DIR")
    a = ap.parse_args()
    if a.self_check:
        return self_check()
    if a.summary:
        return summary(a.summary)
    netmap = json.load(open(os.path.join(a.dir, "netmap.json")))
    role = {n[0]: n[1] for n in netmap["nodes"]}
    svc = {n[0]: {int(s.split("/")[0]) for s in n[7] if s.split("/")[0].isdigit()} for n in netmap["nodes"]}
    bg, lo, hi = load_background(a.dir)
    verd = load_verdicts(a.dir)
    t = time.time()
    pre = {s: fp.profile(s, d) for s, d in bg.items() if d["flows"] >= 20}
    print(f"background profiles: {len(pre):,} ({time.time() - t:.0f} s); {len(verd):,} CONN verdicts on disk", flush=True)
    team_hosts = [(h, svc.get(h, set())) for h, r in role.items() if r == "team" and svc.get(h)]
    hide_in = sorted(s for s, p in pre.items() if role.get(s) == "team" and p["behavior"] == "normal")
    print(f"{len(team_hosts)} team hosts with open services (targets); {len(hide_in)} normal team hosts to hide in")

    plants = []
    flow_out = open(a.save_flows, "w") if a.save_flows else None
    for kind in EXPECT:
        for level in LEVELS:
            for place in PLACEMENTS[kind]:
                for seed in range(a.seed_offset, a.seed_offset + a.seeds):
                    rnd = random.Random(f"{kind}/{level}/{place}/{seed}")
                    src = rnd.choice(hide_in) if place == "hidden" else f"10.0.{rnd.randint(200, 250)}.{rnd.randint(2, 254)}"
                    tgt = rnd.choice([t_ for t_ in team_hosts if (22 in t_[1]) or kind != "bruteforce"])
                    recs = gen(kind, level, rnd, rnd.uniform(lo, hi - 4 * 3600), src, tgt, team_hosts)
                    agg = merged(bg[src], recs) if place == "hidden" else merged(fp.new_agg(), recs)
                    prof = fp.profile(src, agg)
                    ser = collections.defaultdict(list)
                    for r in recs:
                        ser[(r["id.resp_h"], r["id.resp_p"])].append(r["ts"])
                    ev = windows(recs)
                    plants.append({"kind": kind, "level": level, "place": place, "seed": seed, "src": src,
                                   "flows": len(recs), "behavior": prof["behavior"], "profile": prof,
                                   "beacon": any(beacon_to(sorted(ts), k[0]) for k, ts in ser.items()),
                                   "win_kinds": sorted({e[0][1] for e in ev}),
                                   "events": [(json.dumps(list(e[0])), e[1]) for e in ev]})
                    if flow_out:  # [ts, dst, port, proto, state, orig_bytes, resp_bytes, duration]
                        flow_out.write(json.dumps({"i": len(plants) - 1, "src": src, "flows": [
                            [r["ts"], r["id.resp_h"], r["id.resp_p"], r["proto"], r["conn_state"], r["orig_bytes"],
                             r["resp_bytes"], r["duration"]] for r in recs]}) + "\n")
    if flow_out:
        flow_out.close()
    print(f"planted {len(plants)} attacks ({sum(p['flows'] for p in plants):,} flows)", flush=True)

    # 4B: one verdict per signature, as in production
    need = {}
    for p in plants:
        for sig, text in p["events"]:
            if sig not in verd and len(text) > len(need.get(sig, "")):
                need[sig] = text  # the longest example stands for the signature, as in day_classify.py (sigs[k]["ex"])
    bg_verd = dict(verd)  # the report's background figures must not include signatures the plants created
    if need and a.llm:
        t = time.time()
        sc = score(list(need.values()), a.llm)
        verd.update({s: sc.get(tx) for s, tx in need.items()})
        print(f"4B scored {len(need)} new signatures ({time.time() - t:.0f} s)", flush=True)
    for p in plants:
        ps = [verd.get(s) for s, _ in p["events"]]
        own = [verd.get(s) for s, _ in p["events"] if json.loads(s)[1] != "normal"]
        p["p4b"] = None if any(x is None for x in ps) or not ps else max(ps)
        p["p4b_own"] = None if any(x is None for x in own) else max(own, default=0.0)  # 0: no own signature at all
        p["n_unscored"] = sum(x is None for x in ps)
        del p["events"]

    report(plants, pre, role, bg_verd, a.dir)
    out = a.out or os.path.join(V8_DIR, os.path.basename(a.dir.rstrip("/")), "plant_results.json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    json.dump({"dir": a.dir, "seeds": a.seeds, "llm": bool(a.llm), "plants": plants}, open(out, "w"))
    print(f"\nwrote {out}")


def report(plants, pre, role, verd, d):
    print(f"\n== R4 planted-attack recall ({os.path.basename(d.rstrip('/'))}); 95% bootstrap CIs ==")
    print("  behaviour = flow_profile label is the expected one (any non-normal label in brackets); window = a 60 s CONN"
          "\n  window is port-scan/host-sweep; 4b = max 4B verdict over the plant's CONN windows >= 0.5\n")
    print("  4b own = only the plant's own src-specific signature counts; 4b any = also the shared 'normal' service-mix\n"
          "  verdict its windows inherit (which every ordinary window with that port mix gets too -- not a detection)\n")
    hdr = (f"  {'attack':<11}{'place':<7}{'level':<6}{'n':>4}  {'behaviour':<19}{'(any label)':<19}{'window':<19}"
           f"{'4b own >= 0.5':<19}{'4b any >= 0.5':<19}")
    print(hdr)
    groups = collections.defaultdict(list)
    for p in plants:
        groups[(p["kind"], p["place"], p["level"])].append(p)
        groups[(p["kind"], p["place"], "all")].append(p)
    order = lambda k: (list(EXPECT).index(k[0]), k[1], (LEVELS + ("all",)).index(k[2]))
    for (kind, place, level) in sorted(groups, key=order):
        ps = groups[(kind, place, level)]
        exp = EXPECT[kind]
        right = [int(exp is not None and p["behavior"] == exp) for p in ps]
        anyl = [int(p["behavior"] != "normal") for p in ps]
        win = [int(any(k != "normal" for k in p["win_kinds"])) for p in ps]
        col = lambda xs: fmt(boot_ci(xs)) if xs else "n/a"
        def llm(key):
            sc = [p for p in ps if p[key] is not None]
            return col([int(p[key] >= 0.5) for p in sc]) + ("" if len(sc) == len(ps) else f" n={len(sc)}")
        print(f"  {kind:<11}{place:<7}{level:<6}{len(ps):>4}  {(col(right) if exp else 'no label'):<19}"
              f"{col(anyl):<19}{col(win):<19}{llm('p4b_own'):<19}{llm('p4b'):<19}")
        if level == "all":
            print()
    bc = [int(p["beacon"]) for p in plants if p["kind"] == "beacon"]
    if bc:
        print(f"\n  beacon detector (beacon_to) on the planted C2 series: {fmt(boot_ci(bc))}")
    wrong = collections.Counter((p["kind"], p["behavior"]) for p in plants
                                if p["behavior"] not in ("normal", EXPECT[p["kind"]]))
    if wrong:
        print("  mislabelled (attack -> label): " + ", ".join(f"{k}->{l} x{n}" for (k, l), n in wrong.most_common()))

    print("\n== background alarms (no ground truth: an upper bound on false positives) ==")
    by = collections.defaultdict(collections.Counter)
    for s, p in pre.items():
        by[p["behavior"]][role.get(s) or "unlisted"] += 1
    for lab in sorted(by, key=lambda l: -sum(by[l].values())):
        print(f"  {lab:<16}{sum(by[lab].values()):>6} sources  ({', '.join(f'{r} {n}' for r, n in by[lab].most_common())})")
    hiv = [p for s, p in verd.items() if s.startswith('["CONN", "normal"')]
    if hiv:
        print(f"  4B: {sum(p >= 0.5 for p in hiv)}/{len(hiv)} 'normal' CONN service-mix signatures score >= 0.5 "
              f"(each one is shared by every ordinary window with that port mix)")
    ep = os.path.join(d, "events.jsonl.gz")
    if os.path.exists(ep):  # event-weighted alarm rate of background CONN windows
        n = hi = 0
        for l in gzip.open(ep, "rt"):
            if '"type": "CONN"' in l:
                r = json.loads(l); n += 1; hi += (r.get("p_malicious") or 0) >= 0.5
        print(f"  4B: {hi:,}/{n:,} = {hi / max(1, n):.0%} of background CONN windows score >= 0.5")


DETECTORS = {"behaviour": lambda p: EXPECT[p["kind"]] is not None and p["behavior"] == EXPECT[p["kind"]],
             "any label": lambda p: p["behavior"] != "normal",
             "window": lambda p: any(k != "normal" for k in p["win_kinds"]),
             "4b own": lambda p: (p["p4b_own"] or 0) >= 0.5,
             "beacon det": lambda p: p["beacon"]}


def cluster_ci(per_event, n=2000, seed=0):
    """Pooled recall with a two-level bootstrap: resample events, then plants within each (plants in one event share
    its background, so they are not independent draws)."""
    r = random.Random(seed)
    evs = [v for v in per_event if v]
    allv = [x for v in evs for x in v]
    if not allv:
        return (float("nan"),) * 3
    bs = []
    for _ in range(n):
        smp = [x for v in (evs[r.randrange(len(evs))] for _ in evs) for x in (v[r.randrange(len(v))] for _ in v)]
        bs.append(sum(smp) / len(smp))
    bs.sort()
    return sum(allv) / len(allv), bs[int(0.025 * n)], bs[int(0.975 * n)]


def summary(dirs):
    runs = {os.path.basename(d.rstrip("/")): json.load(open(os.path.join(d, "plant_results.json")))["plants"] for d in dirs}
    print(f"== R4 across {len(runs)} events ({', '.join(runs)}); pooled recall, 95% CI from an event-level bootstrap ==")
    print(f"  {'attack':<11}{'place':<7}{'n':>5}  " + "".join(f"{k:<20}" for k in DETECTORS))
    for kind in EXPECT:
        for place in PLACEMENTS[kind]:
            per = {e: [p for p in ps if p["kind"] == kind and p["place"] == place] for e, ps in runs.items()}
            n = sum(map(len, per.values()))
            cells = []
            for name, f in DETECTORS.items():
                if (name == "behaviour" and EXPECT[kind] is None) or (name == "beacon det" and kind != "beacon"):
                    cells.append("-"); continue
                cells.append(fmt(cluster_ci([[int(bool(f(p))) for p in v] for v in per.values()])))
            print(f"  {kind:<11}{place:<7}{n:>5}  " + "".join(f"{c:<20}" for c in cells))
    print("\n  by intensity (behaviour label, or any label for bruteforce; all events pooled):")
    print(f"  {'attack':<11}{'place':<7}" + "".join(f"{l:<20}" for l in LEVELS))
    for kind in EXPECT:
        f = DETECTORS["behaviour" if EXPECT[kind] else "any label"]
        for place in PLACEMENTS[kind]:
            cells = [fmt(cluster_ci([[int(bool(f(p))) for p in ps if p["kind"] == kind and p["place"] == place
                                      and p["level"] == lv] for ps in runs.values()])) for lv in LEVELS]
            print(f"  {kind:<11}{place:<7}" + "".join(f"{c:<20}" for c in cells))
    print("\n  per event (behaviour label; any label for bruteforce; beacon = beacon detector), all levels and placements:")
    print(f"  {'attack':<11}" + "".join(f"{e[:14]:<15}" for e in runs))
    for kind in EXPECT:
        f = DETECTORS["beacon det" if kind == "beacon" else "behaviour" if EXPECT[kind] else "any label"]
        print(f"  {kind:<11}" + "".join(f"{sum(bool(f(p)) for p in ps if p['kind'] == kind) / max(1, sum(p['kind'] == kind for p in ps)):<15.0%}"
                                        for ps in runs.values()))
    wrong = collections.Counter((p["kind"], p["behavior"]) for ps in runs.values() for p in ps
                                if p["behavior"] not in ("normal", EXPECT[p["kind"]]))
    print("\n  mislabelled, all events (attack -> label): " + ", ".join(f"{k}->{l} x{n}" for (k, l), n in wrong.most_common()))
    own = [p for ps in runs.values() for p in ps if DETECTORS["window"](p)]
    print(f"  4B on the plants' own scan/sweep signatures: {sum(DETECTORS['4b own'](p) for p in own)}/{len(own)} >= 0.5; "
          f"4B on plants with no own signature: always inherits a shared service-mix verdict")


def self_check():
    rnd = random.Random(1)
    th = [(f"10.100.{t}.{h}", {22, 80}) for t in range(101, 130) for h in range(2, 8)]
    for kind in EXPECT:
        for lv in LEVELS:
            recs = gen(kind, lv, rnd, 1e9, "10.0.250.9", th[0], th)
            assert recs and all(r["_planted"] for r in recs) and recs == sorted(recs, key=lambda r: r["ts"]), kind
    big = gen("portscan", "high", random.Random(2), 1e9, "10.0.250.9", th[0], th)
    assert len({r["id.resp_p"] for r in big}) == 1000
    p = fp.profile("x", merged(fp.new_agg(), big))
    assert p["behavior"] == "scan?", p
    fl = gen("flood", "high", random.Random(3), 1e9, "10.0.250.9", th[0], th)
    assert sum(r["orig_bytes"] for r in fl) >= 1e9 and fp.profile("x", merged(fp.new_agg(), fl))["behavior"] == "flood/DoS?"
    # merged() must not mutate the background aggregate
    bg = fp.new_agg()
    for r in gen("beacon", "high", random.Random(4), 1e9, "10.100.101.5", th[0], th):
        fp.add(bg, r)
    before = (bg["flows"], {k: len(v) for k, v in bg["series"].items()}, len(bg["dur"]))
    merged(bg, gen("beacon", "high", random.Random(4), 1e9 + 99, "10.100.101.5", th[0], th))
    assert before == (bg["flows"], {k: len(v) for k, v in bg["series"].items()}, len(bg["dur"]))
    ev = windows(big)
    assert any(e[0][1] == "port-scan" for e in ev)
    print("plant self-check ok")


if __name__ == "__main__":
    sys.exit(main())
