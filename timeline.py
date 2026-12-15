#!/usr/bin/env python3
"""Per-host timelines for the incident layer (V6-PLAN.md C1): one compressed, chronological list of key moments per
team host, every line citing an evidence id E<n> = line n (0-based) of DATASET/events.jsonl.gz.
  timeline.py --dataset ~/wrccdc/invitationals5/dataset-v6 --zeek ~/wrccdc/invitationals5/zeek \
              --netmap viewer-data.json --context ~/wrccdc/invitationals5/context.json --out timelines.json
Key moments: attack-class Suricata alerts and Zeek notices (in or out), successful logins (with the source's role),
interactive SSH, executables/scripts received (+YARA), HTTP/2 or non-HTTP C2 traffic, NEW-SERVICE / LATERAL / VOLUME,
and the 4B model's other events >= 0.9 (grouped). Repeats of the same moment are merged across the whole day (first
time, last time, count, first evidence id), so a line reads "first seen at, until, how often"; capped at MAX_LINES."""
import argparse, collections, datetime, glob, gzip, json, os, re

INFO = {"Not Suspicious Traffic", "Misc activity", "Generic Protocol Command Decode",
        "Device Retrieving External IP Address Detected", "Unknown Traffic"}
MAX_LINES, MAX_CHARS = 70, 11000
a = argparse.ArgumentParser()
a.add_argument("--dataset", required=True)
a.add_argument("--zeek", required=True)
a.add_argument("--netmap", required=True, help="netmap.py output (format 1): host roles")
a.add_argument("--context", help="context.py output: beacons per host")
a.add_argument("--out", required=True)
args = a.parse_args()
nm = json.load(open(args.netmap))
role = {n[0]: n[1] for n in nm["nodes"]}
team_hosts = {n[0]: n[2] for n in nm["nodes"] if n[1] == "team"}
services = {n[0]: n[7] for n in nm["nodes"] if n[1] == "team"}
role_of = lambda ip: role.get(ip) or ("internet" if ip and not ip.startswith(("10.", "192.168.", "172.")) else "outside")
ctx = json.load(open(args.context))["hosts"] if args.context else {}
hhmm = lambda t: datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%H:%M")

names, soft = collections.defaultdict(set), collections.defaultdict(collections.Counter)
for f in glob.glob(os.path.join(args.zeek, "*", "dhcp.log.gz")):
    for l in gzip.open(f, "rt"):
        if l.startswith("{"):
            r = json.loads(l)
            ip = r.get("assigned_addr") or r.get("client_addr")
            if ip in team_hosts and r.get("host_name") and r["host_name"] != "localhost":
                names[ip].add(r["host_name"])
for f in glob.glob(os.path.join(args.zeek, "*", "software.log.gz")):
    for l in gzip.open(f, "rt"):
        if l.startswith("{"):
            r = json.loads(l)
            if r.get("host") in team_hosts and not r.get("software_type", "").endswith("BROWSER"):
                soft[r["host"]][f"{r.get('name')} {r.get('unparsed_version', '')[:40]}".strip()] += 1

# moments[host] -> {(kind, key): [first_ts, last_ts, count, eid of the first, text, priority]}
M = collections.defaultdict(dict)
def add(host, kind, key, e, eid, text, prio):
    k = (kind, key)
    m = M[host].get(k)
    if m:
        if e["ts"] < m[0]:  # events files are per pcap in time order, but keep the earliest just in case
            m[0], m[3] = e["ts"], eid
        m[1] = max(m[1], e["ts"]); m[2] += 1
    else:
        M[host][k] = [e["ts"], e["ts"], 1, eid, text, prio]

for i, l in enumerate(gzip.open(os.path.join(args.dataset, "events.jsonl.gz"), "rt")):
    e = json.loads(l)
    s, d, t, typ, p = e.get("src"), e.get("dst"), e["text"], e["type"], e.get("p_malicious") or 0
    eid = f"E{i}"
    for host, other, inbound in ((d, s, True), (s, d, False)):
        if host not in team_hosts:
            continue
        r_ = role_of(other)
        if r_ in ("red", "c2", "team"):
            who = f"{other} ({r_})"
        else:  # rotating attacker/scoring addresses: thousands of IPs, one line per kind of activity
            who, other = f"rotating {r_} addresses", f"rotating-{r_}"
        if typ == "ALERT":
            cat = t.split('category="', 1)[1].split('"', 1)[0]; sig = t.split('suricata="', 1)[1].split('"', 1)[0]
            if cat not in INFO:
                add(host, "alert", (sig, other), e, eid, f"Suricata {'from' if inbound else 'to'} {who}: {sig}", 1)
        elif typ == "NOTICE":
            add(host, "notice", t.split("note=", 1)[-1].split(" ")[0], e, eid, f"Zeek notice ({who}): {t.split(' ', 3)[-1][:140]}", 1)
        elif typ in ("SSH", "NTLM", "KERBEROS", "RDP") and inbound and re.search(r"(auth_success|success)=True", t):
            sess = re.search(r"session=(\w[\w-]*)", t)
            add(host, "login", (typ, other), e, eid, f"successful {typ} login from {who}" + (f", {sess.group(1)} session" if sess else ""), 1)
        elif typ == "FILE" and inbound and re.search(r"x-dosexec|x-executable|x-elf|x-sh|x-python|x-perl|x-powershell|x-msdos-batch|zip|java-archive", t):
            add(host, "file", (other, re.search(r"mime=(\S+)", t).group(1)), e, eid, f"received file from {who}: {t.split(' via ', 1)[-1][:150]}", 1)
        elif typ == "H2" and not inbound:
            add(host, "c2", (other, "h2"), e, eid, f"HTTP/2 requests to {who}: {t.split('HTTP/2 request ', 1)[-1][:120]}", 1)
        elif typ == "HTTP" and "cleartext HTTP/2" in t and not inbound:
            add(host, "c2", (other, "h2c"), e, eid, f"cleartext HTTP/2 (h2c) connections to {who}", 2)
        elif typ == "PROTO-MISMATCH" and not inbound and role_of(other) in ("red", "c2"):
            add(host, "c2", (other, "mismatch"), e, eid, f"non-standard protocol traffic to {who}: {t.split(' expected=', 1)[-1][:80]}", 2)
        elif typ in ("NEW-SERVICE", "LATERAL", "VOLUME"):
            add(host, typ.lower(), t[:60], e, eid, t[:220], 1)
        elif p >= 0.9 and typ not in ("WEIRD", "CONN"):
            add(host, "model", (typ, other), e, eid, f"4B p>=0.9 {typ} events with {who}, e.g. {t[:130]}", 3)

out = {}
for host, tm in team_hosts.items():
    ms = sorted(M.get(host, {}).values(), key=lambda m: (m[5], m[0]))
    keep, used = [], 0
    for m in ms:  # priority first (1 = sensor evidence, 3 = model-only), then time
        line = f"{hhmm(m[0])}{'-' + hhmm(m[1]) if m[2] > 1 else ''} {m[4]}{f' (x{m[2]})' if m[2] > 1 else ''} [{m[3]}]"
        if len(keep) >= MAX_LINES or used + len(line) > MAX_CHARS:
            break
        keep.append((m[0], line, m[3])); used += len(line)
    dropped = len(ms) - len(keep)
    keep.sort()
    b = ctx.get(host, {}).get("beacons", [])
    header = [f"host {host} (team {tm})" + (f", DHCP names: {', '.join(sorted(names[host]))}" if names.get(host) else ""),
              f"services it answered on: {', '.join(services.get(host) or []) or 'none seen'}",
              f"server software seen: {'; '.join(k for k, _ in soft[host].most_common(4)) or 'none'}"]
    if b:
        header.append("beacons (whole day): " + "; ".join(
            f"to {x[0]}:{x[1]} ({role_of(x[0])}) every {'~' if x[4:] == ['steady-rate'] else ''}{x[2]}s"
            f"{' with jitter' if x[4:] == ['steady-rate'] else ''}, {x[3]} conns" for x in b[:3]))
    out[host] = {"team": tm, "header": header, "lines": [l for _, l, _ in keep], "evidence": [e for _, _, e in keep],
                 "dropped": dropped}
json.dump(out, open(args.out, "w"))
n = [len(v["lines"]) for v in out.values()]
print(f"{len(out)} host timelines; lines per host median {sorted(n)[len(n) // 2]}, max {max(n)}; "
      f"{sum(v['dropped'] > 0 for v in out.values())} hosts hit the cap")
