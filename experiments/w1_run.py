#!/usr/bin/env python3
"""W1 (docs/W1-PREREG.md) step 2: the cloud model analyzes an hour of the network at once, then the evaluation.

Batching: per event and hour, every host with >= 5 flows (w1_build.py) becomes one line; the hour's list, sorted by
flows, is dealt round-robin into ceil(n / 117) chunks so every chunk is a cross-section of the whole hour (each chunk
stays sorted by flows). The hour's test plants are spread over the chunks in seeded order, at most 3 per chunk; a
hidden plant replaces its host's line. Only chunks holding a plant are sent. Each line carries the same day-level
content highlights the per-host teacher saw (attack-tool UAs, alerts / notices, tunnel-like DNS).
Cloud calls: same model as r1_teacher.py; key from the main folder's .env (never printed). Cache:
datasets/v8/<event>/w1_calls.jsonl (resumable). Writes nothing else.

  ./w1_run.py --base .../mac-cluster/datasets [--dry-run] [--workers 4]   # calls the cloud unless --dry-run
  ./w1_run.py --base ... --eval                                            # metrics only (no calls)
W2 (docs/W2-PREREG.md): --tag _fresh3 --all-chunks reads w1_hours_fresh3.json, sends EVERY chunk of each plant hour
(so population hosts get hour votes too) and caches to w1_calls_fresh3.jsonl. Prompt, chunking and budgets unchanged."""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import argparse, collections, concurrent.futures, json, os, random, re, sys, threading, time, urllib.request, uuid
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

EVENTS = ["quals", "invitationals2", "invitationals3", "invitationals4", "invitationals5", "invitationals6"]
ALARM = {"scan?", "flood/DoS?", "exfil?", "beacon/C2?"}
CHUNK, PER_CHUNK = 117, 3
SYSTEM = ("You are a senior SOC analyst in the WRCCDC competition (~25 blue teams on 10.100.101-125.x; an external "
          "scoring engine checks everyone's service ports repeatedly from rotating addresses; a red team runs real "
          "attacks). You are given behavioural summaries of the hosts active in ONE HOUR of the network, one line per "
          "source host, over that hour. Analyze them together: what does ordinary activity look like this hour, and "
          "which hosts stand out as RED-TEAM MALICIOUS (scanning, brute force, exploitation, C2 beaconing, "
          "exfiltration, flooding, lateral movement) rather than the scoring engine or normal service traffic? "
          "Reason briefly, then output one line per host you consider suspicious, exactly 'HOST <ip> SCORE <p>' with "
          "<p> from 0.00 to 1.00. Hosts you do not list count as 0.")


def line(p, cf):
    c = cf.get(p["src"], [0, 0, 0])
    return (f"{p['src']} | flows {p['flows']}, dsts {p['dsts']}, teams {p['teams']}, ports {p['ports']}, est "
            f"{p['est_frac']}, fail {p['fail_frac']}, beacons {p['beacon_series']}, out {p['egress_MB']}MB, in "
            f"{p['ingress_MB']}MB, o/i {p['out_in_ratio']}, med {p['med_dur_s']}s | tool-UAs {c[0]}, alerts {c[1]}, "
            f"odd-DNS {c[2]}")


def chunks(e, w, cf, all_chunks=False):
    """[(chunk id, hour, [(src, text, plant index or None)])] for the chunks that hold a plant (all_chunks: every
    chunk of every hour that holds a plant)."""
    by_hour = collections.defaultdict(list)
    for pl in w["plants"]:
        by_hour[pl["hour"]].append(pl)
    out = []
    for h in sorted(by_hour):
        pls = by_hour[h]; replaced = {pl["profile"]["src"] for pl in pls if pl["hidden"]}
        bg = sorted((p for p in w["hours"][str(h)] if p["src"] not in replaced), key=lambda p: -p["flows"])
        n = max(1, -(-len(bg) // CHUNK), -(-len(pls) // PER_CHUNK))
        cs = [bg[k::n] for k in range(n)]
        order = list(range(len(pls))); random.Random(f"w1/{e}/{h}").shuffle(order)
        put = collections.defaultdict(list)
        for j, k in enumerate(order):
            put[j % n].append(pls[k])
        for ci in range(n):
            if not put[ci] and not all_chunks:
                continue
            rows = [(p["src"], line(p, cf), None) for p in cs[ci]] + \
                   [(pl["profile"]["src"], line(pl["profile"], cf), pl["i"]) for pl in put[ci]]
            rows.sort(key=lambda r: -int(re.search(r"flows (\d+)", r[1]).group(1)))
            out.append((f"{e}/{h}/{ci}", h, rows))
    return out


def load_env(path):
    if os.path.exists(path):
        for ln in open(path):
            ln = ln.strip()
            if ln and not ln.startswith("#") and "=" in ln:
                k, _, v = ln.partition("=")
                os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--base", required=True)
    ap.add_argument("--dry-run", action="store_true"); ap.add_argument("--eval", action="store_true")
    ap.add_argument("--workers", type=int, default=4); ap.add_argument("--timeout", type=int, default=300)
    ap.add_argument("--env", default=os.path.join(os.path.dirname(HERE), "mac-cluster", ".env"))
    ap.add_argument("--tag", default="_fresh2", help="plant set (_fresh2 = W1, _fresh3 = W2)")
    ap.add_argument("--all-chunks", action="store_true", help="W2: also send the chunks that hold no plant")
    a = ap.parse_args()
    from w1_build import hours_file
    sfx = "" if a.tag == "_fresh2" else a.tag
    from r1 import content_flags
    plan = {}
    for e in EVENTS:
        wp = os.path.join(a.base, "v8", e, hours_file(a.tag))
        if os.path.exists(wp):
            plan[e] = chunks(e, json.load(open(wp)), content_flags(a.base, e), a.all_chunks)
    tot = sum(map(len, plan.values()))
    print(f"{tot} chunks to analyze: " + ", ".join(f"{e} {len(c)}" for e, c in plan.items()), flush=True)
    if a.dry_run:
        c = next(iter(plan.values()))[0]
        txt = "\n".join(r[1] for r in c[2])
        print(f"sample chunk {c[0]}: {len(c[2])} hosts, ~{len(txt) // 4:,} tokens\n" + "\n".join(txt.splitlines()[:6]))
        return
    if not a.eval:
        load_env(a.env)
        import cloud_adjudicate as ca
        URL, KEY_ID, MODEL = ca.PROVIDERS["opencode-go"]; k = ca.key(KEY_ID); lock = threading.Lock()

        def ask(rows, h):
            user = f"Hour {h} (unix hour index). {len(rows)} hosts:\n" + "\n".join(r[1] for r in rows)
            for budget in (16000, 32000):  # 120 hosts can need >16k tokens of reasoning (first run: 2 of 3 truncated)
                body = {"model": MODEL, "temperature": 0, "max_tokens": budget,
                        "messages": [{"role": "system", "content": SYSTEM}, {"role": "user", "content": user}]}
                req = urllib.request.Request(URL, data=json.dumps(body).encode(), headers={
                    "Authorization": f"Bearer {k}", "Content-Type": "application/json", "User-Agent": ca.UA,
                    "x-opencode-session": "sess_" + uuid.uuid4().hex})
                r = json.load(urllib.request.urlopen(req, timeout=a.timeout))
                ch = r["choices"][0]; msg = ch["message"].get("content") or ""
                if ch.get("finish_reason") != "length":
                    break
            sc = {}
            for ip, p in re.findall(r"HOST\s+([0-9a-fA-F:.]+)\s+SCORE\s+([01](?:\.\d+)?)", msg):
                sc[ip] = max(sc.get(ip, 0.0), min(1.0, float(p)))
            return {"scores": sc, "finish": ch.get("finish_reason"), "budget": budget, "n_listed": len(sc)}

        for e, cs in plan.items():
            cache = os.path.join(a.base, "v8", e, f"w1_calls{sfx}.jsonl")
            done = {json.loads(l)["chunk"] for l in open(cache)} if os.path.exists(cache) else set()
            todo = [c for c in cs if c[0] not in done]

            def work(c):
                for attempt in range(6):  # a transient outage / rate limit must not burn through every chunk
                    try:  # (W2, 2026-11-14: ~2 h of instant errors failed 176 chunks in minutes)
                        v = ask(c[2], c[1]); break
                    except Exception as ex:
                        detail = f"{type(ex).__name__} {getattr(ex, 'code', '')} {str(ex)[:120]}"
                        print(f"  ! {c[0]} attempt {attempt + 1}: {detail}", flush=True)
                        if attempt == 5:
                            return f"error {type(ex).__name__}"
                        time.sleep(60 * 2 ** attempt)  # 1, 2, 4, 8, 16 min
                with lock, open(cache, "a") as f:
                    f.write(json.dumps({"chunk": c[0], "hosts": [r[0] for r in c[2]],
                                        "plants": [r[2] for r in c[2] if r[2] is not None], **v}) + "\n")
                return v["finish"]
            with concurrent.futures.ThreadPoolExecutor(max_workers=a.workers) as ex:
                res = list(ex.map(work, todo))
            print(f"  {e}: {len(todo)} chunks asked, {sum(str(x).startswith('error') for x in res)} errors, "
                  f"{sum(x == 'length' for x in res)} still truncated", flush=True)
    evaluate(a.base, plan, a.tag, sfx)


def evaluate(base, plan, tag="_fresh2", sfx=""):
    from stats_ci import fmt
    from plant import cluster_ci
    print(f"\n== W1: hour-batch analyst vs per-host teacher on the same plants ({tag}) ==")
    rec, fpr, fpo, trec, trunc = {}, {}, {}, {}, {}
    for e, cs in plan.items():
        cache = os.path.join(base, "v8", e, f"w1_calls{sfx}.jsonl")
        if not os.path.exists(cache):
            continue
        calls = {json.loads(l)["chunk"]: json.loads(l) for l in open(cache)}
        day = {json.loads(l)["src"]: json.loads(l)["behavior"] for l in open(os.path.join(base, "v8", e, "bg_profiles.jsonl"))}
        tp = {json.loads(l)["plant"]: json.loads(l)["p"] for l in open(os.path.join(base, "v8", e, f"teacher_plants{tag}.jsonl"))}
        rec[e], fpr[e], fpo[e], trec[e] = [], [], [], []
        trunc[e] = sum(1 for c in calls.values() if c["finish"] == "length" and not c["n_listed"])
        for cid, h, rows in cs:
            c = calls.get(cid)
            if not c or (c["finish"] == "length" and not c["n_listed"]):
                continue  # no answer: excluded (and reported), not counted as "nothing flagged"
            for src, _, i in rows:
                hit = int(c["scores"].get(src, 0.0) >= 0.5)
                if i is not None:
                    rec[e].append(hit)
                    if tp.get(i) is not None:
                        trec[e].append(int(tp[i] >= 0.5))
                else:
                    fpr[e].append(hit)
                    if day.get(src) not in ALARM:
                        fpo[e].append(hit)
    ev = [e for e in rec if rec[e]]
    for e in ev:
        print(f"  {e:<16} plants {len(rec[e]):>3}: recall {sum(rec[e]) / len(rec[e]):.0%} (per-host teacher "
              f"{sum(trec[e]) / max(1, len(trec[e])):.0%}) | other hosts flagged {sum(fpr[e]) / len(fpr[e]):.1%}, "
              f"of those the rules don't alarm on {sum(fpo[e]) / len(fpo[e]):.1%} | truncated chunks {trunc[e]}")
    print(f"\n  pooled recall, hour-batch analyst:       {fmt(cluster_ci([rec[e] for e in ev]))}")
    print(f"  pooled recall, per-host teacher (same):  {fmt(cluster_ci([trec[e] for e in ev]))}")
    print(f"  other hosts flagged (all):               {fmt(cluster_ci([fpr[e] for e in ev]))}")
    print(f"  other hosts flagged (rules don't alarm): {fmt(cluster_ci([fpo[e] for e in ev]))}   "
          f"<- vs 37 % for the per-host teacher (R1, ordinary hosts)")


if __name__ == "__main__":
    sys.exit(main())
