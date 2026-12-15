#!/usr/bin/env python3
"""Network map of a competition day: every host with a role guessed from evidence, and who talked to whom.
  netmap.py --out ~/wrccdc/invitationals5 > netmap.json      (reads zeek/*/conn.log.gz + events/*.jsonl.gz)
  netmap.py --out ~/wrccdc/quals --name "WRCCDC 2026 Quals" --date 2026-01-31 --viewer viewer
      -> viewer/data/quals.json + entry in viewer/events.json (the self-hosted viewer, see viewer/README.md)
Roles (evidence-based guesses, not ground truth):
  team      10.100.<team>.<host> (and 192.168.50.x team-internal)
  red       outside the team nets and any of: attack-tool user-agent, attack-class Suricata alert as source,
            C2/payload server (beacon target of team hosts, target of HTTP-POST-on-443, served executables,
            received ATTACK_RESPONSE data)
  scoring   outside the team nets, touches >= 10 teams, no red evidence (collapsed into one node)
  internet  public IPs without red evidence (one node)
  other     remaining non-team private hosts (collapsed into one node)"""
import argparse, collections, glob, gzip, ipaddress, json, os, re

TOOLS = re.compile(r"user_agent=(gobuster|sqlmap|WPScan|Nikto|hydra|Mozilla/5\.0 \(compatible; Nmap|masscan|ffuf|feroxbuster|dirbuster|nuclei)", re.I)
ATTACK_CATS = {"Web Application Attack", "Attempted Administrator Privilege Gain", "Successful Administrator Privilege Gain",
               "Attempted User Privilege Gain", "Successful User Privilege Gain", "Attempted Information Leak",
               "Information Leak", "A Network Trojan was detected", "Executable code was detected",
               "Detection of a Network Scan", "Attempted Denial of Service", "Large Scale Information Leak",
               "Malware Command and Control Activity Detected", "Exploit Kit Activity Detected"}
a = argparse.ArgumentParser()
a.add_argument("--out", required=True, help="a day_ingest.py output directory")
a.add_argument("--team-net", default="10.100.0.0/16", help="team networks; the team number is the third octet")
a.add_argument("--internal", default="192.168.50.0/24", help="comma list of other internal (team-side) networks")
a.add_argument("--name", help="event name shown in the viewer (default: directory name)")
a.add_argument("--date", default="", help="event date shown in the viewer")
a.add_argument("--viewer", help="viewer directory: write data/<id>.json there and add the event to events.json")
args = a.parse_args()
TEAM_NET = ipaddress.ip_network(args.team_net)
INTERNAL = [ipaddress.ip_network(n) for n in args.internal.split(",") if n]
out = os.path.expanduser(args.out)


def team_of(ip):
    try:
        a_ = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if a_ in TEAM_NET:
        return int(ip.split(".")[2])
    if any(a_ in n for n in INTERNAL):
        return "lan"
    return None


def is_public(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


ev = collections.defaultdict(lambda: collections.Counter())   # host -> evidence counters
teams_touched = collections.defaultdict(set)
for f in glob.glob(os.path.join(out, "events", "*.jsonl.gz")):
    for l in gzip.open(f, "rt"):
        e = json.loads(l)
        s, d, t = e["src"], e["dst"], e["text"]
        if e["type"] == "HTTP" and (m := TOOLS.search(t)):
            ev[s]["tool:" + ("nmap" if "Nmap" in m.group(1) else m.group(1).split("/")[0].lower())] += 1
        elif e["type"] == "ALERT":
            cat = t.split('category="', 1)[1].split('"', 1)[0]
            sig = t.split('suricata="', 1)[1].split('"', 1)[0]
            if "ATTACK_RESPONSE" in sig and d:  # data leaving a team server towards d
                ev[d]["received-attack-response"] += 1
            elif "port 443 (POST)" in sig and d:
                ev[d]["c2:http-post-443-target"] += 1
            elif cat in ATTACK_CATS or re.match(r"ET (SCAN|EXPLOIT|WEB_SERVER|WEB_SPECIFIC_APPS|MALWARE|TROJAN)", sig):
                ev[s]["alert:" + cat] += 1
        elif e["type"] == "FILE" and "x-dosexec" in t or e["type"] == "FILE" and "x-executable" in t:
            if not is_public(s):  # CDNs serving Windows/Linux updates are not red-team payload servers
                ev[s]["served-executable"] += 1
        elif e["type"] == "PROTO-MISMATCH" and d:
            ev[d]["c2:non-http-on-80-target"] += 1
ctx = json.load(open(os.path.join(out, "context.json")))["hosts"] if os.path.exists(os.path.join(out, "context.json")) else {}
for h, c in ctx.items():
    if c.get("beacon_targets", 0) >= 3 and team_of(h) is None and not is_public(h) and not h.endswith(".255"):  # public = telemetry
        ev[h]["c2:beacon-target-of-%d" % c["beacon_targets"]] += 1

services = collections.defaultdict(collections.Counter)
edges = collections.Counter(); ebytes = collections.Counter(); hosts = collections.Counter(); origc = collections.Counter()
for f in glob.glob(os.path.join(out, "zeek", "*", "conn.log.gz")):
    for l in gzip.open(f, "rt"):
        if not l.startswith("{"):
            continue
        r = json.loads(l)
        s, d = r.get("id.orig_h"), r.get("id.resp_h")
        if not s or not d or s.startswith(("10.1.3.", "fe80:", "ff02:")) or d.startswith(("fe80:", "ff02:", "224.", "239.", "255.")):
            continue
        hosts[s] += 1; hosts[d] += 1; origc[s] += 1
        for x, y in ((s, d), (d, s)):
            if team_of(y) not in (None, "lan"):
                teams_touched[x].add(team_of(y))
        edges[(s, d)] += 1; ebytes[(s, d)] += (r.get("orig_bytes") or 0) + (r.get("resp_bytes") or 0)
        if r.get("conn_state") == "SF" and team_of(d) not in (None, "lan"):
            services[d][f"{r.get('id.resp_p')}/{r.get('service') or r.get('proto')}"] += 1


def role(ip):
    if team_of(ip) is not None:
        return "team"
    e = ev[ip]
    strong = any(k.startswith(("tool:", "c2:", "served-")) for k in e) or \
        sum(v for k, v in e.items() if k.startswith("alert:")) >= 10 or (e and hosts[ip] >= 5000)
    if strong and not (set(e) == {"c2:non-http-on-80-target"} and e["c2:non-http-on-80-target"] < 50):
        return "red"
    if e:
        return "red-rotating"  # few alerts each (e.g. the LFI reading /etc/passwd from ~1,000 throwaway addresses)
    if is_public(ip):
        return "internet"
    if len(teams_touched[ip]) >= 10:
        return "scoring"
    return "other"


node_of = {}
for ip in hosts:
    r = role(ip)
    if r == "team" and origc[ip] < 10 and sum(services[ip].values()) < 10:
        continue  # a real machine talks or serves; sweeps and proxy-answering routers create ghost addresses
    node_of[ip] = {"internet": "INTERNET", "scoring": "SCORING", "other": "OTHER", "red-rotating": "RED-ROTATING"}.get(r, ip)
nodes = {}
for ip, n in node_of.items():
    r = role(ip)
    x = nodes.setdefault(n, {"id": n, "role": r, "ips": 0, "conns": 0, "team": team_of(ip) if r == "team" else None,
                             "evidence": collections.Counter(), "teams_touched": set()})
    x["ips"] += 1; x["conns"] += hosts[ip]; x["evidence"].update(ev[ip]); x["teams_touched"] |= teams_touched[ip]
    if r == "team":
        x["services"] = sorted(services[ip].items(), key=lambda kv: -kv[1])[:5]
agg = collections.Counter(); aggb = collections.Counter()
for (s, d), n in edges.items():
    if s not in node_of or d not in node_of:
        continue
    a_, b_ = node_of[s], node_of[d]
    if a_ != b_:
        agg[(a_, b_)] += n; aggb[(a_, b_)] += ebytes[(s, d)]
# compact format read by viewer/netmap.js (format 1): nodes [id, role, team, ips, conns, teams_reached, evidence, services],
# edges [src, dst, conns, bytes]; role "c2" = red host whose evidence is C2 / payload serving
def sub(x):
    if x["role"] == "red" and any(k.startswith(("c2:", "served-")) for k in x["evidence"]):
        return "c2"
    return x["role"]


ident = os.path.basename(os.path.normpath(out))
doc = {"format": 1,
       "meta": {"id": ident, "name": args.name or ident, "date": args.date, "team_net": args.team_net,
                "generated_by": "netmap.py", "sensors": "Zeek + Suricata events of " + out},
       "nodes": [[x["id"], sub(x), x["team"] if x["team"] is not None else "", x["ips"], x["conns"], len(x["teams_touched"]),
                  dict(x["evidence"].most_common(6)), [k for k, _ in x.get("services", [])]] for x in nodes.values()],
       "edges": [[s, d, n, aggb[(s, d)]] for (s, d), n in agg.items()]}
if args.viewer:
    os.makedirs(os.path.join(args.viewer, "data"), exist_ok=True)
    json.dump(doc, open(os.path.join(args.viewer, "data", ident + ".json"), "w"), separators=(",", ":"))
    ep = os.path.join(args.viewer, "events.json")
    evs = [e for e in (json.load(open(ep)) if os.path.exists(ep) else []) if e["id"] != ident]
    evs.append({"id": ident, "name": doc["meta"]["name"], "date": args.date, "file": f"data/{ident}.json"})
    json.dump(sorted(evs, key=lambda e: e["date"] or e["id"]), open(ep, "w"), indent=1)
    print(f"wrote {args.viewer}/data/{ident}.json and updated {ep}")
else:
    print(json.dumps(doc, separators=(",", ":")))
