#!/usr/bin/env python3
"""A5 (docs/A5-PREREG.md): give the 4B verified facts with each event — host location + IP owner (offline ASN),
the source's day-long flow profile, attack-tool UAs / alerts, and whether the server name belongs to the IP's owner.
Facts only (no rule verdicts). Same qclassd one-token method as production.

  ./a5.py --prepare [--base datasets]   # laptop: texts for inv5's hand labels + A3d's five cloud-judged sets
                                        # -> datasets/v8/a5/<set>_{plain,facts}.jsonl
  ./a5.py --run --dir DIR               # ON mac1: qclassd on all three Macs; arms A (plain, production question),
                                        # F (facts, production question), FC (facts + A3c's context paragraph)
  ./a5.py --eval [--base datasets]"""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import argparse, csv, ipaddress, json, os, re, sys, threading, time, urllib.request
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
import a3, a3c

EVENTS = ["quals", "invitationals2", "invitationals3", "invitationals4", "invitationals6"]
ARMS = {"A": ("plain", a3.QUESTION), "F": ("facts", a3.QUESTION), "FC": ("facts", a3c.Q_CTX),
        "FD": ("factsdir", a3.QUESTION),  # FD added 2026-11-16 (amendment, before any A5 result): + explicit direction
        "FH": ("factshost", a3.QUESTION)}  # FH added 2026-11-16 (amendment 2, before any A5 result): FD + host type/roles
MACS = {"mac1": "127.0.0.1", "mac2": "mac2.local", "mac3": "mac3.local"}


def fmt_host(role, f):
    if not f:
        return None
    s = f"{role} {f['ip']}: {f['where']}"
    if f.get("owner"):
        s += f", owned by {f['owner']}"
    if "flows" in f:
        s += (f"; over the whole day it sent {f['flows']} flows to {f['dsts']} hosts in {f['teams']} team networks on "
              f"{f['ports']} distinct ports, {f['est_frac']:.0%} of connections established and {f['fail_frac']:.0%} failed")
    if f.get("attack_tool_UAs") or f.get("alerts_notices"):
        s += (f"; attack-tool user agents seen from it today: {f.get('attack_tool_UAs', 0)}; "
              f"IDS alerts / Zeek notices involving it today: {f.get('alerts_notices', 0)}")
    return s


def name_fact(text, dst):
    import label_build as lb
    if not dst or "owner" not in dst:
        return None
    m = re.search(r"server_name=(\S+)", text) or re.search(r"^HTTP \S+ -> \S+ \S+ ([a-z0-9.-]+\.[a-z]{2,})/", text, re.I)
    if not m:
        return None
    name = m[1].lower().rstrip("."); own = dst["owner"].upper(); labels = set(name.split("."))
    brand = next((b for b, keys in lb.BRAND.items() if labels & set(keys)), None)
    if brand and brand.upper() in own:
        return f"the server name {name} belongs to {brand.title()}, the same organisation that owns the destination IP"
    if any(c in own for c in lb.CDN):
        return f"the destination IP is a shared CDN ({dst['owner']}), so it cannot confirm who {name} is"
    if brand:
        return f"the server name {name} suggests {brand.title()}, but the destination IP belongs to {dst['owner']} (mismatch)"
    return None


def direction(fs, fd):
    """Explicit traffic direction from the two ends' locations (Kaden's suggestion)."""
    if not fs or not fd:
        return None
    ws, wd = fs["where"], fd["where"]
    team = lambda w: w.startswith("team network")
    comp = lambda w: w.startswith("private, outside")
    if team(ws) and team(wd):
        return ("direction: within one team's network" if ws == wd else
                "direction: cross-team — from one team's network into another team's network")
    if team(ws):
        return ("direction: outbound — a team machine to the public internet" if wd == "public internet" else
                "direction: outbound — a team machine to a non-team host in the competition network" if comp(wd) else
                f"direction: outbound — a team machine to {wd}")
    if team(wd):
        return ("direction: inbound — from the public internet into a team network" if ws == "public internet" else
                "direction: inbound — from a non-team host in the competition network into a team network" if comp(ws) else
                f"direction: inbound — from {ws} into a team network")
    return "direction: neither end is in a team network"


def host_type(role, h, hos):
    """HOSTOS facts for a defended end: OS with its evidence, roles, AD domain (host_os.py output)."""
    x = (hos or {}).get(h)
    if not x or x["os"] == "unknown":
        return None
    s = f"{role} {h} is a {x['os'].title()} machine (evidence: {'; '.join(e.split(': ', 1)[1] for e in x['evidence'][:2])})"
    if x.get("roles"):
        s += f", serving {', '.join(x['roles'][:3])}"
    if x.get("domain"):
        s += f", Windows domain {x['domain']}"
    return s


def facts(text, prof, cf, with_direction=False, hos=None):
    import label_build as lb
    s, d = lb.ends(text)
    fs, fd = lb.host_facts(s, prof, cf), lb.host_facts(d, prof, cf)
    parts = [x for x in ((direction(fs, fd) if with_direction else None), fmt_host("source", fs),
                         fmt_host("destination", fd), name_fact(text, fd),
                         (host_type("source", s, hos) if hos else None), (host_type("destination", d, hos) if hos else None)) if x]
    return text + ("\n[verified facts from today's logs] " + " | ".join(parts) if parts else "")


def prepare(base):
    from r5 import load_hand
    out = os.path.join(base, "v8", "a5"); os.makedirs(out, exist_ok=True)

    def ctx(e):
        prof = {json.loads(l)["src"]: json.loads(l) for l in open(os.path.join(base, e, "flow_profiles.jsonl"))}
        return prof, json.load(open(os.path.join(base, "v8", e, "content_flags.json")))
    hosp = lambda e: json.load(open(os.path.join(base, "v8", "hostos", f"{e}_host_os.json")))["hosts"]
    prof, cf = ctx("invitationals5")
    sets = {"inv5hand": [(h[0], h[2]) for h in load_hand(base)]}
    for e in EVENTS:
        items = [json.loads(l) for l in open(os.path.join(base, "v8", "a3d", f"{e}_set.jsonl"))]
        sets[e] = [(i["sig"], i["text"]) for i in items if "cloud" in i]
    for name, rows in sets.items():
        p, c = (prof, cf) if name == "inv5hand" else ctx(name)
        hos = hosp("invitationals5" if name == "inv5hand" else name)
        with open(os.path.join(out, f"{name}_plain.jsonl"), "w") as f1, open(os.path.join(out, f"{name}_facts.jsonl"), "w") as f2, \
                open(os.path.join(out, f"{name}_factsdir.jsonl"), "w") as f3, open(os.path.join(out, f"{name}_factshost.jsonl"), "w") as f4:
            for sig, t in rows:
                f1.write(json.dumps({"sig": sig, "text": t}) + "\n")
                f2.write(json.dumps({"sig": sig, "text": facts(t, p, c)}) + "\n")
                f3.write(json.dumps({"sig": sig, "text": facts(t, p, c, True)}) + "\n")
                f4.write(json.dumps({"sig": sig, "text": facts(t, p, c, True, hos)}) + "\n")
        print(f"{name}: {len(rows)}")
    ex = [json.loads(l) for l in open(os.path.join(out, "inv5hand_facts.jsonl"))]
    print("\nexample:\n" + max(ex[:40], key=lambda r: len(r["text"]))["text"])


def run(d):
    names = ["inv5hand"] + EVENTS
    jobs = [(n, a) for n in names for a in ARMS if not os.path.exists(os.path.join(d, f"{n}_{a}.scores.jsonl"))]
    lock = threading.Lock()

    def worker(mac):
        url = f"http://{MACS[mac]}:8097"
        while True:
            with lock:
                if not jobs:
                    return
                n, a = jobs.pop(0)
            kind, q = ARMS[a]; items = [json.loads(l) for l in open(os.path.join(d, f"{n}_{kind}.jsonl"))]
            t0 = time.time(); res = {}
            for i in range(0, len(items), 20):
                b = items[i:i + 20]
                body = json.dumps({"question": q, "options": None, "menu": "D", "texts": [x["text"] for x in b]}).encode()
                r = json.load(urllib.request.urlopen(urllib.request.Request(url + "/classify", body,
                                                     {"Content-Type": "application/json"}), timeout=900))
                for x, rr in zip(b, r["results"]):
                    res[x["sig"]] = (rr["probs"]["yes"] if rr["probs"] else 0.5, rr["coverage"])
            with open(os.path.join(d, f"{n}_{a}.scores.jsonl"), "w") as f:
                for s, (p, c) in res.items():
                    f.write(json.dumps({"sig": s, "p": p, "cov": c}) + "\n")
            with lock:
                print(f"[{time.strftime('%H:%M')}] {n} {a} on {mac}: {len(res)} in {time.time() - t0:.0f} s", flush=True)
    ths = [threading.Thread(target=worker, args=(m,)) for m in MACS]
    [t.start() for t in ths]; [t.join() for t in ths]
    print("A5_RUN_DONE", flush=True)


def evaluate(base):
    from r5 import ci, load_hand, wci
    from stats_ci import auc, delong
    d = os.path.join(base, "v8", "a5")
    sc = lambda n, a: {json.loads(l)["sig"]: json.loads(l)["p"] for l in open(os.path.join(d, f"{n}_{a}.scores.jsonl"))}
    hand = load_hand(base); sigs = [h[0] for h in hand]; y = [h[3] for h in hand]; w = [h[6] for h in hand]
    nh = [h[1] != "HTTP" for h in hand]
    S = {a: [sc("inv5hand", a)[s] for s in sigs] for a in ARMS}
    sub = lambda s, keep: auc([v for v, t, k in zip(s, y, keep) if t and k], [v for v, t, k in zip(s, y, keep) if not t and k])
    print(f"== A5 on inv5's {len(y)} hand labels ({sum(y)} malicious; non-HTTP {sum(nh)}) — Qwen3.5-4B one-token ==\n")
    print(f"  {'arm':<34}{'sample AUC':<22}{'whole-day AUC':<22}{'non-HTTP':>9}{'HTTP':>7}")
    names = {"A": "A  plain (production)", "F": "F  + verified facts", "FC": "FC + facts + context paragraph",
             "FD": "FD + facts + explicit direction", "FH": "FH + facts + direction + host type"}
    for a in ARMS:
        print(f"  {names[a]:<34}{ci(y, S[a]):<22}{wci(y, S[a], w):<22}{sub(S[a], nh):>9.3f}{sub(S[a], [not x for x in nh]):>7.3f}")
    cl = [h[5] if h[5] is not None else 0.5 for h in hand]
    print(f"  {'cloud (no facts)':<34}{ci(y, cl):<22}{wci(y, cl, w):<22}{sub(cl, nh):>9.3f}{sub(cl, [not x for x in nh]):>7.3f}")
    aa, af, _, p = delong(y, S["A"], S["F"])
    print(f"\n  PRIMARY  F − A: {af:.3f} − {aa:.3f} = {af - aa:+.3f}, DeLong p = {p:.4f} -> "
          f"{'supported' if af > aa and p < 0.05 else 'not supported'}")
    for x, z in (("FC", "A"), ("FC", "F"), ("FD", "F"), ("FD", "A"), ("FH", "FD"), ("FH", "A")):
        b0, b1, _, pp = delong(y, S[z], S[x]); print(f"  {x} − {z}: {b1:.3f} − {b0:.3f} = {b1 - b0:+.3f}, p = {pp:.4f}")
    ix = [i for i, k in enumerate(nh) if k]
    b0, b1, _, pp = delong([y[i] for i in ix], [S["A"][i] for i in ix], [S["F"][i] for i in ix])
    print(f"  non-HTTP F − A: {b1:.3f} − {b0:.3f}, p = {pp:.4f}")
    print("\n  secondary — agreement with the cloud's call (the cloud saw no facts), five events:")
    pool = {a: [] for a in ARMS}; py = []
    for e in EVENTS:
        items = {json.loads(l)["sig"]: json.loads(l) for l in open(os.path.join(base, "v8", "a3d", f"{e}_set.jsonl"))}
        cj = [s for s, i in items.items() if "cloud" in i]; ye = [int(items[s]["cloud"] >= 0.5) for s in cj]
        se = {a: sc(e, a) for a in ARMS}
        row = "  ".join(f"{a} {auc([se[a][s] for s, t in zip(cj, ye) if t], [se[a][s] for s, t in zip(cj, ye) if not t]):.3f}" for a in ARMS)
        print(f"    {e:<16} n {len(cj)}: {row}")
        py += ye
        for a in ARMS:
            pool[a] += [se[a][s] for s in cj]
    b0, b1, _, pp = delong(py, pool["A"], pool["F"])
    print(f"    pooled F − A: {b1:.3f} − {b0:.3f} = {b1 - b0:+.3f}, p = {pp:.4f}")
    return 0


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--base", default=os.path.join(HERE, "datasets"))
    ap.add_argument("--dir", default=os.path.join(HERE, "datasets", "v8", "a5"))
    ap.add_argument("--prepare", action="store_true"); ap.add_argument("--run", action="store_true")
    ap.add_argument("--eval", action="store_true")
    a = ap.parse_args()
    return prepare(a.base) if a.prepare else run(a.dir) if a.run else evaluate(a.base)


if __name__ == "__main__":
    sys.exit(main())
