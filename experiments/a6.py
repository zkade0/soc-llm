#!/usr/bin/env python3
"""A6 (docs/DEEP-PREREG.md): A5's best facts (FH) + deep pcap facts (TCP/IP OS, JA4 spread, YARA, server software,
AD actions, S6 behaviour) for the 4B, on inv5's hand labels. Same qclassd one-token method as production.

  ./a6.py --prepare            # laptop: datasets/v8/a6/inv5hand_{plain,factshost,deep}.jsonl (+ coverage)
  ./a6.py --run --dir DIR      # ON mac1: qclassd on all three Macs; arms A, FH, FX
  ./a6.py --eval"""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import argparse, collections, glob, gzip, json, os, sys, threading, time, urllib.request
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

ARMS = {"A": "plain", "FH": "factshost", "FX": "deep"}
MACS = {"mac1": "127.0.0.1", "mac2": "mac2.local", "mac3": "mac3.local"}
QUESTION = None  # filled from a3 at run time (production question)
AD_NAME = {"dcsync": "DCSync (directory replication) requests", "netlogon-pwset2": "ZeroLogon-style machine password resets",
           "netlogon-auth3": "Netlogon authentication attempts", "recon": "directory recon calls",
           "coercion": "authentication-coercion calls", "remote-exec": "remote service/task creation"}


def deep_ctx(base):
    v8 = os.path.join(base, "v8")
    deep = json.load(open(os.path.join(v8, "deep", "invitationals5_deep.json")))
    hos = json.load(open(os.path.join(v8, "hostos", "invitationals5_host_os.json")))["hosts"]
    s6 = json.load(open(os.path.join(v8, "s6", "invitationals5_s6.json")))
    ad = collections.defaultdict(lambda: collections.defaultdict(lambda: [0, set()]))
    for f in glob.glob(os.path.join(v8, "ad_parts", "*_invitationals5.json.gz")):
        for r in json.load(gzip.open(f, "rt")):
            a = ad[r["src"]][r["kind"]]; a[0] += r["n"]; a[1].add(r["dst"])
    # JA4 spread: fingerprint -> hosts using it, destinations seen (examples, capped per host in deep_scan)
    use, dst = collections.Counter(), collections.defaultdict(set)
    for f in glob.glob(os.path.join(v8, "deep", "scan_invitationals5_m*.json")):
        for h, m in json.load(open(f))["ja4"].items():
            for fp, (n, ex) in m.items():
                use[fp] += 1; dst[fp].update(e.rsplit(":", 1)[0] if e.count(":") == 1 else e for e in ex)
    return deep["hosts"], deep.get("ja4_names", {}), hos, s6, ad, use, dst


def deep_line(role, h, C):
    H, names, hos, s6, ad, use, dst = C
    x = H.get(h) or {}; parts = []
    t = x.get("tcp_os")
    if t:
        side = (x.get("tcp") or {}).get("as_server") or (x.get("tcp") or {}).get("as_client") or {}
        s = f"{role} {h}'s TCP/IP stack looks like {t} (initial TTL {side.get('ittl')})"
        ho = (hos.get(h) or {}).get("os")
        if ho and ho != "unknown" and {"macos/bsd": "linux"}.get(t, t) != ho:
            s += f", which disagrees with its banners / user agents ({ho})"
        parts.append(s)
    j = (x.get("ja4") or [None])[0]
    if j:
        fp = j["fp"]; nd = len(dst[fp])
        s = f"{role}'s main TLS client fingerprint" + (f" matches {names[fp]} and" if names.get(fp) else "")
        s += f" is used by {use[fp]} host{'s' if use[fp] != 1 else ''}"
        if nd <= 2:
            s += f", only ever toward {', '.join(sorted(dst[fp]))}"
        parts.append(s)
    for y in (x.get("yara") or [])[:2]:
        parts.append(f"{role} {y}")
    sw = sorted(set(x.get("software") or []))[:3]
    if sw:
        parts.append(f"{role} runs " + "; ".join(sw))
    for k, (n, dcs) in sorted((ad.get(h) or {}).items(), key=lambda kv: -kv[1][0]):
        if k == "netlogon-auth3" and n < 50:
            continue
        parts.append(f"{role} made {n} {AD_NAME.get(k, k)} to {len(dcs)} domain controller{'s' if len(dcs) != 1 else ''}")
    b = s6.get(h)
    if b:
        s = f"{role} was active in {b['active_hours']} distinct hours"
        if b["beacon_regularity"] >= 0.8 and b.get("beacon_kind"):
            s += f" and contacts one service at a steady ~{b['beacon_period_s']:.0f} s interval (regularity {b['beacon_regularity']:.2f})"
        if b["tls_n"] >= 10 and b["tls_nosni_frac"] >= 0.5:
            s += f"; {b['tls_nosni_frac']:.0%} of its {b['tls_n']} TLS connections name no server"
        parts.append(s)
    return parts


def prepare(base):
    import label_build as lb
    a5d, out = os.path.join(base, "v8", "a5"), os.path.join(base, "v8", "a6")
    os.makedirs(out, exist_ok=True)
    C = deep_ctx(base)
    plain = [json.loads(l) for l in open(os.path.join(a5d, "inv5hand_plain.jsonl"))]
    fh = {json.loads(l)["sig"]: json.loads(l)["text"] for l in open(os.path.join(a5d, "inv5hand_factshost.jsonl"))}
    cov = collections.Counter()
    with open(os.path.join(out, "inv5hand_plain.jsonl"), "w") as f1, open(os.path.join(out, "inv5hand_factshost.jsonl"), "w") as f2, \
            open(os.path.join(out, "inv5hand_deep.jsonl"), "w") as f3:
        for r in plain:
            s, d = lb.ends(r["text"])
            parts = (deep_line("source", s, C) if s else []) + (deep_line("destination", d, C) if d else [])
            for p in parts:
                for k in ("TCP/IP", "TLS client", "matching", "runs", "domain controller", "active in"):
                    if k in p:
                        cov[k] += 1
            cov["any"] += bool(parts)
            f1.write(json.dumps(r) + "\n"); f2.write(json.dumps({"sig": r["sig"], "text": fh[r["sig"]]}) + "\n")
            f3.write(json.dumps({"sig": r["sig"], "text": fh[r["sig"]] + ("\n[deep facts from the packet captures] " + " | ".join(parts) if parts else "")}) + "\n")
    print(f"inv5hand: {len(plain)} labels; with a deep line {cov['any']}; fact mentions {dict(cov)}")
    ex = [json.loads(l) for l in open(os.path.join(out, "inv5hand_deep.jsonl"))]
    print("\nexample:\n" + max(ex, key=lambda r: r["text"].count("|"))["text"][:2500])


def run(d):
    import a3
    jobs = [a for a in ARMS if not os.path.exists(os.path.join(d, f"inv5hand_{a}.scores.jsonl"))]
    lock = threading.Lock()

    def worker(mac):
        url = f"http://{MACS[mac]}:8097"
        while True:
            with lock:
                if not jobs:
                    return
                a = jobs.pop(0)
            items = [json.loads(l) for l in open(os.path.join(d, f"inv5hand_{ARMS[a]}.jsonl"))]
            t0 = time.time(); res = {}
            for i in range(0, len(items), 20):
                b = items[i:i + 20]
                body = json.dumps({"question": a3.QUESTION, "options": None, "menu": "D", "texts": [x["text"] for x in b]}).encode()
                r = json.load(urllib.request.urlopen(urllib.request.Request(url + "/classify", body, {"Content-Type": "application/json"}), timeout=900))
                for x, rr in zip(b, r["results"]):
                    res[x["sig"]] = (rr["probs"]["yes"] if rr["probs"] else 0.5, rr["coverage"])
            with open(os.path.join(d, f"inv5hand_{a}.scores.jsonl"), "w") as f:
                for s, (p, c) in res.items():
                    f.write(json.dumps({"sig": s, "p": p, "cov": c}) + "\n")
            with lock:
                print(f"[{time.strftime('%H:%M')}] {a} on {mac}: {len(res)} in {time.time() - t0:.0f} s", flush=True)
    ths = [threading.Thread(target=worker, args=(m,)) for m in MACS]
    [t.start() for t in ths]; [t.join() for t in ths]
    print("A6_RUN_DONE", flush=True)


def evaluate(base):
    from r5 import ci, load_hand, wci
    from stats_ci import auc, delong
    d = os.path.join(base, "v8", "a6")
    hand = load_hand(base); sigs = [h[0] for h in hand]; y = [h[3] for h in hand]; w = [h[6] for h in hand]
    nh = [h[1] != "HTTP" for h in hand]
    S = {a: [{json.loads(l)["sig"]: json.loads(l)["p"] for l in open(os.path.join(d, f"inv5hand_{a}.scores.jsonl"))}[s] for s in sigs] for a in ARMS}
    sub = lambda s, keep: auc([v for v, t, k in zip(s, y, keep) if t and k], [v for v, t, k in zip(s, y, keep) if not t and k])
    print(f"== A6 on inv5's {len(y)} hand labels ({sum(y)} malicious; non-HTTP {sum(nh)}) — Qwen3.5-4B one-token ==\n")
    print(f"  {'arm':<40}{'sample AUC':<22}{'whole-day AUC':<22}{'non-HTTP':>9}{'HTTP':>7}")
    nm = {"A": "A  plain (production)", "FH": "FH A5 facts + direction + host type", "FX": "FX FH + deep pcap facts"}
    for a in ARMS:
        print(f"  {nm[a]:<40}{ci(y, S[a]):<22}{wci(y, S[a], w):<22}{sub(S[a], nh):>9.3f}{sub(S[a], [not x for x in nh]):>7.3f}")
    b0, b1, _, p = delong(y, S["FH"], S["FX"])
    print(f"\n  PRIMARY  FX − FH: {b1:.3f} − {b0:.3f} = {b1 - b0:+.3f}, DeLong p = {p:.4f} -> {'supported' if b1 > b0 and p < 0.05 else 'not supported'}")
    b0, b1, _, p = delong(y, S["A"], S["FX"]); print(f"  FX − A: {b1:.3f} − {b0:.3f} = {b1 - b0:+.3f}, p = {p:.4f}")
    ix = [i for i, k in enumerate(nh) if k]
    b0, b1, _, p = delong([y[i] for i in ix], [S["FH"][i] for i in ix], [S["FX"][i] for i in ix])
    print(f"  non-HTTP FX − FH: {b1:.3f} − {b0:.3f}, p = {p:.4f}")


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--base", default=os.path.join(HERE, "datasets"))
    ap.add_argument("--dir", default=os.path.join(HERE, "datasets", "v8", "a6"))
    ap.add_argument("--prepare", action="store_true"); ap.add_argument("--run", action="store_true")
    a = ap.parse_args()
    return prepare(a.base) if a.prepare else run(a.dir) if a.run else evaluate(a.base)


if __name__ == "__main__":
    sys.exit(main())
