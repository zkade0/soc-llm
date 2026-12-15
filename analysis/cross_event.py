#!/usr/bin/env python3
"""Cross-event recurrence analysis across WRCCDC captures (quals + invitationals 2-5).

The per-event analyses (flow_profile.py, netmap.py) each describe ONE capture. This asks what none of them can:
what repeats ACROSS events? The adversary re-addresses hosts between events, so the IP is an UNSTABLE key -- a
scanner is a scanner on a new address every round. So we key recurrence on durable, IP-independent fingerprints:

  1. Behaviour-pattern recurrence -- does every event carry the same attack archetypes (scan / beacon / flood /
     exfil / scoring-engine)? The generalisation claim: the structure of an attack day is stable, not overfit.
  2. Tooling / technique fingerprint -- the SAME attack tools (nmap, sqlmap, gobuster, hydra ...), Suricata alert
     categories, and C2 / served-payload patterns recurring across events. This survives re-addressing: it is the
     adversary's TRADECRAFT, read from netmap.py's evidence, not its address.
  3. Behavioural-signature shape -- each notable source reduced to a coarse, address-free signature (archetype +
     fan-out band + beacon? + egress band + established/failed regime). The SAME shape in >=2 events = the same
     KIND of actor recurring, whatever IP it wore.

Exact-IP reuse is reported too, but only as a bonus (strong when present, absent otherwise -- not the basis).
Reads each event dir's flow_profiles.jsonl + netmap.json. Stdlib only.

  ./cross_event.py quals:~/agg/quals inv2:~/agg/invitationals2 ... inv5:<dir> [--out cross_event.json]
"""
import argparse, collections, json, os, re, sys

TEAM = re.compile(r'^(?:10\.100\.\d+\.|192\.168\.50\.)')
IPRE = re.compile(r'^\d+\.\d+\.\d+\.\d+$')
BEHAVIORS = ["scan?", "flood/DoS?", "exfil?", "scoring-engine?", "beacon/C2?"]


def is_team(ip):
    return bool(TEAM.match(ip or ""))


def norm_evidence(k):
    """Collapse an evidence key to an address-free tradecraft token."""
    if k.startswith("tool:"):
        return "tool:" + k[5:]
    if k.startswith("alert:"):
        return "alert:" + k[6:]
    if k.startswith("c2:beacon-target"):
        return "c2:beacon-target"
    if k.startswith("c2:"):
        return k
    if k in ("served-executable", "received-attack-response"):
        return k
    return None


def band(x, edges):
    for i, e in enumerate(edges):
        if x <= e:
            return i
    return len(edges)


def sig_shape(p):
    """Address-free actor signature: archetype + fan-out band + beacon? + egress band + est/fail regime."""
    fan = band(p["dsts"], [5, 50, 500])                 # 0:1-5 1:6-50 2:51-500 3:500+
    eg = band(p["egress_MB"], [1, 100, 1000])           # 0:<1MB 1:<100 2:<1G 3:>=1G
    beac = 1 if p["beacon_series"] >= 1 else 0
    if p["est_frac"] >= 0.6:
        regime = "est"
    elif p["fail_frac"] >= 0.6:
        regime = "fail"
    else:
        regime = "mix"
    return (p["behavior"], f"fan{fan}", f"beac{beac}", f"eg{eg}", regime)


def load_event(d):
    ev = {"sources": {}, "redinfra": {}, "mix": collections.Counter(),
          "tradecraft": collections.Counter(), "nprof": 0}
    fp = os.path.join(d, "flow_profiles.jsonl")
    if os.path.exists(fp):
        for l in open(fp):
            l = l.strip()
            if not l:
                continue
            p = json.loads(l)
            ev["nprof"] += 1
            ev["mix"][p["behavior"]] += 1
            if p["behavior"] != "normal":
                ev["sources"][p["src"]] = p
    nm = os.path.join(d, "netmap.json")
    if os.path.exists(nm):
        doc = json.load(open(nm))
        for node in doc.get("nodes", []):
            nid, role = node[0], node[1]
            evidence = node[6] if len(node) > 6 else {}
            for k, c in evidence.items():
                tok = norm_evidence(k)
                if tok:
                    ev["tradecraft"][tok] += c
            if role in ("red", "c2") and IPRE.match(nid):
                ev["redinfra"][nid] = {"role": role, "conns": node[4]}
    return ev


def section(t):
    print("\n" + "=" * 80 + "\n" + t + "\n" + "=" * 80)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("events", nargs="+", help="name:dir pairs")
    ap.add_argument("--out", default="cross_event.json")
    a = ap.parse_args()
    order, data = [], {}
    for spec in a.events:
        name, d = spec.split(":", 1)
        order.append(name)
        data[name] = load_event(os.path.expanduser(d))
    N = len(order)

    # ---- 1. behaviour-pattern recurrence ----
    section("1. BEHAVIOUR-PATTERN RECURRENCE  (same attack archetypes every event?)")
    print(f"  {'archetype':<16}" + "".join(f"{n:>9}" for n in order) + f"{'in #ev':>8}")
    archetype_events = {}
    for b in BEHAVIORS:
        counts = [data[n]["mix"].get(b, 0) for n in order]
        nev = sum(1 for c in counts if c > 0)
        archetype_events[b] = nev
        print(f"  {b:<16}" + "".join(f"{c:>9}" for c in counts) + f"{nev:>6}/{N}")
    print(f"  {'profiled srcs':<16}" + "".join(f"{data[n]['nprof']:>9}" for n in order))
    universal = [b for b, n in archetype_events.items() if n == N]
    print(f"\n  archetypes in ALL {N} events: {universal or 'none'}")

    # ---- 2. tooling / technique fingerprint ----
    section("2. TOOLING / TECHNIQUE FINGERPRINT  (same tradecraft across events, IP-independent)")
    all_tok = collections.Counter()
    for n in order:
        for tok in data[n]["tradecraft"]:
            all_tok[tok] += 1
    print(f"  {'tradecraft token':<40}" + "".join(f"{n:>9}" for n in order) + f"{'in #ev':>8}")
    for tok, nev in sorted(all_tok.items(), key=lambda kv: (-kv[1], kv[0])):
        marks = "".join((f"{data[n]['tradecraft'][tok]:>9}" if tok in data[n]["tradecraft"] else f"{'·':>9}") for n in order)
        print(f"  {tok:<40}{marks}{nev:>6}/{N}")
    universal_tok = [t for t, n in all_tok.items() if n == N]
    print(f"\n  tradecraft in ALL {N} events: {universal_tok or 'none'}")

    # ---- 3. behavioural-signature shape recurrence ----
    section("3. BEHAVIOURAL-SIGNATURE SHAPE  (same KIND of actor across events, address-free)")
    sig_events = collections.defaultdict(set)
    for n in order:
        for ip, p in data[n]["sources"].items():
            if is_team(ip):
                continue
            sig_events[sig_shape(p)].add(n)
    recur_sig = {s: evs for s, evs in sig_events.items() if len(evs) >= 2}
    print(f"  recurring actor signatures (>=2 events): {len(recur_sig)} of {len(sig_events)} distinct")
    print(f"  {'signature (archetype, fan-out, beacon, egress, regime)':<56}{'#ev':>5}  events")
    for s, evs in sorted(recur_sig.items(), key=lambda kv: -len(kv[1])):
        print(f"  {str(s):<56}{len(evs):>5}  {','.join(n for n in order if n in evs)}")

    # ---- bonus: exact-IP reuse ----
    section("BONUS: exact-IP reuse  (weak key -- adversary re-addresses; strong only when present)")
    red_events = collections.defaultdict(set)
    for n in order:
        for ip in data[n]["redinfra"]:
            red_events[ip].add(n)
    src_events = collections.defaultdict(set)
    for n in order:
        for ip in data[n]["sources"]:
            if not is_team(ip):
                src_events[ip].add(n)
    rr = {ip: e for ip, e in red_events.items() if len(e) >= 2}
    rs = {ip: e for ip, e in src_events.items() if len(e) >= 2}
    print(f"  red/C2 IPs reused across events: {len(rr)}")
    for ip, e in sorted(rr.items(), key=lambda kv: -len(kv[1]))[:15]:
        print(f"    {ip:<18}{len(e)}  {','.join(n for n in order if n in e)}")
    print(f"  notable-behaviour source IPs reused across events: {len(rs)}")
    for ip, e in sorted(rs.items(), key=lambda kv: -len(kv[1]))[:15]:
        print(f"    {ip:<18}{len(e)}  {','.join(n for n in order if n in e)}")

    out = {"events": order, "mix": {n: dict(data[n]["mix"]) for n in order},
           "archetype_events": archetype_events, "universal_archetypes": universal,
           "tradecraft_events": dict(all_tok), "universal_tradecraft": universal_tok,
           "tradecraft_by_event": {n: dict(data[n]["tradecraft"]) for n in order},
           "recurring_signatures": {str(s): sorted(evs) for s, evs in recur_sig.items()},
           "ip_reuse_red": {ip: sorted(e) for ip, e in rr.items()},
           "ip_reuse_sources": {ip: sorted(e) for ip, e in rs.items()}}
    json.dump(out, open(a.out, "w"), indent=1)
    print(f"\nwrote {a.out}")


if __name__ == "__main__":
    sys.exit(main())
