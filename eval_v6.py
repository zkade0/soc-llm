#!/usr/bin/env python3
"""V6-PLAN.md part-specific measures (A2/A3, B1-B6 named checks, C1-C6) for one v6 dataset directory.
  eval_v6.py datasets/invitationals5-v6"""
import collections, gzip, json, os, re, sys
D = sys.argv[1]
nm = json.load(open(os.path.join(D, "netmap.json")))
role = {n[0]: n[1] for n in nm["nodes"]}
redc2 = {h for h, r in role.items() if r in ("red", "c2")}
c2 = {h for h, r in role.items() if r == "c2"}
ev_by_type = collections.defaultdict(list)
for i, l in enumerate(gzip.open(os.path.join(D, "events.jsonl.gz"), "rt")):
    e = json.loads(l)
    if e["type"] in ("H2", "SMB", "NEW-SERVICE", "LATERAL", "VOLUME", "FILE", "SSH", "SSL") or (e["type"] == "HTTP" and "cleartext HTTP/2" in e["text"]):
        ev_by_type["PRI" if e["type"] == "HTTP" else e["type"]].append(e)
p = lambda v: [x["p_malicious"] for x in v if x["p_malicious"] is not None]
share = lambda v, t=.5: f"{sum(x >= t for x in p(v)) / max(1, len(p(v))):.0%} >= {t}"
print("== A")
pri = ev_by_type["PRI"]; print(f"A2 h2c preface events: {len(pri):,}; {share(pri)}; mean p {sum(p(pri)) / max(1, len(p(pri))):.2f}")
readme = open(os.path.join(D, "README.md")).read(); print("A3", re.search(r"\(\d+ unscored[^)]*\)", readme).group(0))
print("== B")
h2 = ev_by_type["H2"]; paths = collections.Counter((e["dst"], re.search(r"path=(\S+)", e["text"]).group(1)) for e in h2)
print(f"B1 H2 events {len(h2):,} ({share(h2)}); top paths: {paths.most_common(4)}; SMB events {len(ev_by_type['SMB'])}")
inter = [e for e in ev_by_type["SSH"] if "session=interactive" in e["text"]]
print(f"B2 interactive SSH events {len(inter)}; from red/C2-role hosts: {sum(e['src'] in redc2 for e in inter)}; "
      f"sessions labelled at all: {sum('session=' in e['text'] for e in ev_by_type['SSH'])}")
ss = [e for e in ev_by_type["SSL"] if "self_signed=true" in e["text"]]
print(f"B3 self-signed TLS events {len(ss):,} ({share(ss)}); to red/C2 hosts: {sum(e['dst'] in redc2 for e in ss)}")
ns = ev_by_type["NEW-SERVICE"]; print(f"B4 NEW-SERVICE {len(ns)} ({share(ns)}); port 112: " +
      str([round(e['p_malicious'] or 0, 2) for e in ns if ':112/' in e['text']][:6]))
lat, vol = ev_by_type["LATERAL"], ev_by_type["VOLUME"]
print(f"B5 LATERAL {len(lat)}; VOLUME {len(vol)}: " + "; ".join(f"{e['text'][:110]} p={e['p_malicious']}" for e in vol))
fh = [e for e in ev_by_type["FILE"] if "sha256=" in e["text"]]; fy = [e for e in fh if "yara=" in e["text"]]
print(f"B6 FILE events with sha256 {len(fh)}, with YARA hits {len(fy)}; rules: " +
      str(collections.Counter(r for e in fy for r in re.search(r"yara=(\S+)", e["text"]).group(1).split(",")).most_common(6)))
for src in ("10.234.234.234", "10.213.37.35"):
    x = [e for e in fh if e["src"] == src]
    print(f"   from {src}: {len(x)} hashed files, e.g. " + "; ".join(sorted({e['text'].split(' mime=')[1][:95] for e in x})[:3]))
print("== C")
inc = [json.loads(l) for l in open(os.path.join(D, "incidents.jsonl"))]
rev = [r for r in inc if r.get("reviewed")]
cited, valid = sum(r.get("cited", 0) for r in rev), sum(r.get("cited_valid", 0) for r in rev)
tc = [r["time_consistent"] for r in rev if "time_consistent" in r]
print(f"C1/C2 {len(inc)} hosts, {len(rev)} reviewed; verdicts {dict(collections.Counter(r.get('compromised') for r in inc))}; "
      f"parse failures {sum(not r.get('parse_ok') for r in rev)}; truncated {sum(r.get('finish') == 'length' for r in rev)}")
print(f"C-1 evidence validity: {valid}/{cited} cited ids valid ({(cited - valid) / max(1, cited):.2%} invalid, limit < 2%); "
      f"time-consistent {sum(tc)}/{len(tc)}")
ctx = json.load(open(os.path.join(D, "context.json")))["hosts"]
V = {r["host"]: r.get("compromised") for r in inc}
beac = {h for h in V if any(b[0] in c2 for b in ctx.get(h, {}).get("beacons", []))}
print(f"C-2 recall proxy: hosts beaconing to a C2-role server {len(beac)}; marked yes {sum(V[h] == 'yes' for h in beac)} "
      f"({sum(V[h] == 'yes' for h in beac) / max(1, len(beac)):.0%}, target >= 90%)")
touched = set()
for s_, d_, n, b in nm["edges"]:
    if s_ in redc2 or s_ == "RED-ROTATING": touched.add(d_)
    if d_ in redc2 or d_ == "RED-ROTATING": touched.add(s_)
T = json.load(open(os.path.join(D, "timelines.json")))
clean = [h for h in V if h not in touched and not any("Suricata" in l for l in T[h]["lines"])]
print(f"C-3 FP proxy: hosts never touched by red/C2/rotating-red and no Suricata attack alert: {len(clean)}; marked yes "
      f"{sum(V[h] == 'yes' for h in clean)} ({sum(V[h] == 'yes' for h in clean) / max(1, len(clean)):.0%}, target <= 5%)")
teams = lambda hs: {T[h]["team"] for h in hs}
cp = os.path.join(D, "comp.json")  # v7: the detected teams; v6 datasets have none (Inv5 teams 101-125)
TEAMS = set(json.load(open(cp))["teams"]) if os.path.exists(cp) else set(range(101, 126))
ring = {t for t in {v["team"] for v in T.values()} if t in TEAMS}
yes_t, beac_t = teams(h for h in V if V[h] == "yes") & ring, teams(beac) & ring
print(f"C-5 teams with >= 1 compromised host found: {len(yes_t)}/{len(TEAMS)}; with C2 beacons: {len(beac_t)}/{len(TEAMS)}; "
      f"beaconing teams missed: {sorted(beac_t - yes_t)}")
c4 = [json.loads(l) for l in open(os.path.join(D, "c4.jsonl"))]
S = [x for x in c4 if x["p27"] is not None]
agree = sum((x["p4"] >= .5) == (x["p27"] >= .5) for x in S)
up = sum(x["p4"] < .5 <= x["p27"] for x in S); down = sum(x["p27"] < .5 <= x["p4"] for x in S)
print(f"C-6 27B vs 4B on {len(S)} borderline signatures: same side of 0.5 {agree / len(S):.1%}; 27B flips up {up}, down {down}; "
      f"by type {collections.Counter(x['type'] for x in S if (x['p4'] >= .5) != (x['p27'] >= .5)).most_common(5)}")
