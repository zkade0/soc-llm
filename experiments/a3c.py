#!/usr/bin/env python3
"""A3c (docs/A3c-PREREG.md): is the cloud's lead the prompt, the reasoning, or the model? Local models on the inv5
hand labels with (B) the cloud's domain context in one-token mode, (C/D/E) the cloud's exact prompt with brief
visible reasoning (thinking off, 1,200-token cap = the cloud's), parsed exactly like cloud_adjudicate.py.

  ./a3c.py --run [--base datasets]   # run ON mac1 (laptop-free): one job list per Mac, servers already started
  ./a3c.py --eval [--base datasets]
Servers: mlx_lm server on :8098 of every Mac (reasoning arms; the request's "model" picks the model), qclassd on
mac3 :8097 (arm B). No cloud calls."""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import argparse, concurrent.futures, json, os, re, sys, threading, time, urllib.request
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
import a3
from r5 import ci, load_hand, wci
from stats_ci import auc, delong

SYSTEM = (  # = cloud_adjudicate.SYSTEM (copied so this runs without its imports)
    "You are a senior SOC analyst adjudicating network-security events from the WRCCDC cyber-defense "
    "competition. Context you must use: ~25 blue teams each run identical services on 10.100.101-125.x. "
    "An external SCORING ENGINE repeatedly connects to every team's standard service ports (80,443,22,25,445,"
    "53,...) to check uptime -- on the wire one scoring source looks like a broad host sweep, but it is BENIGN "
    "(reaches many teams, service ports only, connections complete, no attack tooling). A separate RED TEAM "
    "runs real attacks: port/vuln scans with attack tools (nmap, gobuster, sqlmap, nikto, hydra), brute force, "
    "exploitation, C2 beacons, lateral movement, exfiltration. Judge whether the event reflects RED-TEAM "
    "MALICIOUS activity (not the scoring engine, not normal service traffic). Reason briefly, then end with "
    "exactly one line: 'SCORE: <p>' where <p> is your probability from 0.00 (benign) to 1.00 (malicious).")
CONTEXT = SYSTEM.split(" Judge whether")[0].split("Context you must use: ")[1]  # domain facts only, for arm B
Q_CTX = CONTEXT + " " + a3.QUESTION
LAN = {"mac1": "mac1.local", "mac2": "mac2.local", "mac3": "mac3.local"}
JOBS = {  # arm -> (mac, kind, model); run in this order per Mac
    "mac1": [("C-qwen3.5-4b-reason", "reason", "mlx-community/Qwen3.5-4B-4bit"),
             ("E-deepseek-v4-pro-qwen3.5-9b-reason", "reason", "mlx-community/DeepSeek-V4-Pro-Qwen3.5-9B-4bit")],
    "mac2": [("D-qwen3.5-9b-reason", "reason", "mlx-community/Qwen3.5-9B-4bit"),
             ("E-gemma-4-12b-reason", "reason", "mlx-community/gemma-4-12B-it-4bit")],
    "mac3": [("B-qwen3.5-4b-1tok-context", "onetoken", None),
             ("E-gemma-4-e4b-reason", "reason", "mlx-community/gemma-4-E4B-it-qat-4bit")],
}
PRIMARY = ("C-qwen3.5-4b-reason", "A-qwen3.5-4b-1tok")


def parse(msg):  # = cloud_adjudicate.ask's parsing
    m = re.findall(r"SCORE:\s*([01](?:\.\d+)?)", msg)
    if not m:
        m = re.findall(r"\b(0?\.\d+|1\.0+|0|1)\b", msg)
    return (max(0.0, min(1.0, float(m[-1]))), True) if m else (0.5, False)


def reason(url, model, text, timeout=900):
    body = {"model": model, "temperature": 0, "max_tokens": 1200, "chat_template_kwargs": {"enable_thinking": False},
            "messages": [{"role": "system", "content": SYSTEM},
                         {"role": "user", "content": "Event:\n" + text + "\n\nAdjudicate."}]}
    req = urllib.request.Request(url + "/v1/chat/completions", json.dumps(body).encode(), {"Content-Type": "application/json"})
    t0 = time.time(); r = json.load(urllib.request.urlopen(req, timeout=timeout))
    ch = r["choices"][0]; msg = (ch["message"].get("content") or "")
    p, ok = parse(msg)
    return {"p": p, "parsed": ok, "finish": ch.get("finish_reason"), "tokens": r.get("usage", {}).get("completion_tokens"),
            "secs": round(time.time() - t0, 2), "text": msg[:1500]}


def run(base):
    hand = load_hand(base); lock = threading.Lock()

    def job(mac, arm, kind, model):
        out = os.path.join(base, "invitationals5", f"a3c_{arm}.jsonl")
        if os.path.exists(out):
            return
        t0 = time.time(); rows = {}
        if kind == "onetoken":
            url = f"http://{LAN[mac]}:8097"
            for i in range(0, len(hand), 20):
                b = hand[i:i + 20]
                body = json.dumps({"question": Q_CTX, "options": None, "menu": "D", "texts": [h[2] for h in b]}).encode()
                d = json.load(urllib.request.urlopen(urllib.request.Request(url + "/classify", body,
                                                     {"Content-Type": "application/json"}), timeout=900))
                for h, r in zip(b, d["results"]):
                    rows[h[0]] = {"p": r["probs"]["yes"] if r["probs"] else 0.5, "parsed": bool(r["probs"]),
                                  "coverage": r["coverage"]}
        else:
            url = f"http://{LAN[mac]}:8098"
            with concurrent.futures.ThreadPoolExecutor(4) as ex:  # mlx_lm server batches concurrent decodes
                futs = {ex.submit(reason, url, model, h[2]): h[0] for h in hand}
                for f in concurrent.futures.as_completed(futs):
                    try:
                        rows[futs[f]] = f.result()
                    except Exception as e:
                        rows[futs[f]] = {"p": 0.5, "parsed": False, "error": f"{type(e).__name__} {str(e)[:150]}"}
                    if len(rows) % 50 == 0:
                        print(f"  {arm}: {len(rows)}/{len(hand)}", flush=True)
        el = time.time() - t0
        with open(out, "w") as f:
            f.write(json.dumps({"_meta": {"arm": arm, "model": model or "qclassd (mac3)", "n": len(rows),
                                          "seconds": round(el), "s_per_sig": round(el / len(rows), 3)}}) + "\n")
            for k, v in rows.items():
                f.write(json.dumps({"sig": k, **v}) + "\n")
        with lock:
            print(f"[{time.strftime('%H:%M')}] {arm} on {mac}: {len(rows)} in {el:.0f} s, "
                  f"{sum(not v.get('parsed') for v in rows.values())} unparsed", flush=True)

    def worker(mac):
        for arm, kind, model in JOBS[mac]:
            try:
                job(mac, arm, kind, model)
            except Exception as e:
                print(f"[{time.strftime('%H:%M')}] {arm} on {mac} FAILED: {type(e).__name__} {str(e)[:200]}", flush=True)
    ths = [threading.Thread(target=worker, args=(m,)) for m in JOBS]
    [t.start() for t in ths]; [t.join() for t in ths]
    print("A3C_RUN_DONE", flush=True)


def evaluate(base):
    hand = load_hand(base)
    sigs = [h[0] for h in hand]; y = [h[3] for h in hand]; w = [h[6] for h in hand]
    nh = [h[1] != "HTTP" for h in hand]
    arms = {}
    d = {json.loads(l)["sig"]: json.loads(l) for l in list(open(os.path.join(base, "invitationals5", "a3_qwen3.5-4b.jsonl")))[1:]}
    arms["A-qwen3.5-4b-1tok"] = ([d[s]["AB"] for s in sigs], 1.03 * 2 / 3, 0)  # A3's best menu (AB, 0.761): the harder bar; 2 of 3 asks
    for mac in JOBS:
        for arm, _, _ in JOBS[mac]:
            p = os.path.join(base, "invitationals5", f"a3c_{arm}.jsonl")
            if os.path.exists(p):
                rows = [json.loads(l) for l in open(p)]; m = rows[0]["_meta"]; r = {x["sig"]: x for x in rows[1:]}
                arms[arm] = ([r[s]["p"] for s in sigs], m["s_per_sig"], sum(not r[s].get("parsed") for s in sigs))
    arms["cloud (DeepSeek-Flash)"] = ([h[5] if h[5] is not None else 0.5 for h in hand], None, 0)

    def sub(s, keep):
        return auc([v for v, t, k in zip(s, y, keep) if t and k], [v for v, t, k in zip(s, y, keep) if not t and k])
    print(f"== A3c on the inv5 hand labels: {len(y)} signatures, {sum(y)} malicious; non-HTTP {sum(nh)} ({sum(a and b for a, b in zip(y, nh))} malicious) ==\n")
    print(f"  {'arm':<38}{'sample AUC':<22}{'whole-day AUC':<22}{'non-HTTP':>9}{'HTTP':>7}{'s/sig':>7}{'unparsed':>9}")
    for a, (s, t, u) in arms.items():
        print(f"  {a:<38}{ci(y, s):<22}{wci(y, s, w):<22}{sub(s, nh):>9.3f}{sub(s, [not x for x in nh]):>7.3f}"
              f"{(format(t, '.2f') if t else '—'):>7}{u:>9}")
    if PRIMARY[0] not in arms:
        print("\nprimary arm missing"); return 1
    a1, a0, _, p = delong(y, arms[PRIMARY[1]][0], arms[PRIMARY[0]][0])
    print(f"\n  PRIMARY  {PRIMARY[0]} − {PRIMARY[1]}: {a0:.3f} − {a1:.3f} = {a0 - a1:+.3f}, DeLong p = {p:.3f}"
          f"  -> {'supported' if a0 > a1 and p < 0.05 else 'not supported'}")
    print("\n  secondary (paired DeLong; all labels | non-HTTP only):")
    pairs = [("B-qwen3.5-4b-1tok-context", "A-qwen3.5-4b-1tok"), ("C-qwen3.5-4b-reason", "B-qwen3.5-4b-1tok-context"),
             ("D-qwen3.5-9b-reason", "C-qwen3.5-4b-reason"), ("C-qwen3.5-4b-reason", "cloud (DeepSeek-Flash)")] + \
            [(a, "C-qwen3.5-4b-reason") for a in arms if a.startswith("E-")]
    ix = [i for i, k in enumerate(nh) if k]
    for x, z in pairs:
        if x in arms and z in arms:
            b1, b0, _, pp = delong(y, arms[z][0], arms[x][0])
            n1, n0, _, pn = delong([y[i] for i in ix], [arms[z][0][i] for i in ix], [arms[x][0][i] for i in ix])
            print(f"    {x:<38} vs {z:<30} {b0:.3f} vs {b1:.3f} p {pp:.3f} | {n0:.3f} vs {n1:.3f} p {pn:.3f}")
    return 0


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--base", default=os.path.join(HERE, "datasets"))
    ap.add_argument("--run", action="store_true"); ap.add_argument("--eval", action="store_true")
    a = ap.parse_args()
    return run(a.base) if a.run else evaluate(a.base)


if __name__ == "__main__":
    sys.exit(main())
