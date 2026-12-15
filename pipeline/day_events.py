#!/usr/bin/env python3
"""Day-level events (V6-PLAN.md B4, B5) that one pcap file can't show; written to OUT/events/_day.jsonl.gz so
follow_classify/day_classify classify them like any other events. Rare by construction (unlike v4's host tags):
  NEW-SERVICE  a team host starts offering an uncommon port more than an hour after its first service (backdoor
               listener); common service ports are skipped because Zeek only "knows" a service once someone connects
  LATERAL      first established admin-port connection (22/135/139/445/3389/5985/5986) between two team hosts after the
               first hour of the capture; cross-team if the teams differ
  VOLUME       a team host's outbound bytes to non-team hosts in a 10-minute bucket > 20x its own median and >= 50 MB
  day_events.py --out ~/wrccdc/invitationals5 [--team-net 10.100.0.0/16]"""
import argparse, collections, datetime, glob, gzip, ipaddress, json, os, statistics

a = argparse.ArgumentParser()
a.add_argument("--out", required=True)
a.add_argument("--comp", default="")
a.add_argument("--team-net", default="10.100.0.0/16")
args = a.parse_args()
out = os.path.expanduser(args.out)
NET = ipaddress.ip_network(args.team_net)
COMMON = {20, 21, 22, 23, 25, 53, 67, 68, 69, 80, 88, 110, 111, 123, 135, 137, 138, 139, 143, 161, 389, 443, 445, 464,
          465, 514, 587, 593, 636, 993, 995, 1433, 1521, 2049, 3000, 3268, 3269, 3306, 3389, 5353, 5355, 5432, 5985, 5986,
          6379, 8000, 8008, 8080, 8443, 8888, 9090, 9200, 27017}
ADMIN = {22: "ssh", 135: "msrpc", 139: "netbios", 445: "smb", 3389: "rdp", 5985: "winrm", 5986: "winrm-tls"}
hhmm = lambda t: datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%H:%M")


def team(ip):
    try:
        return int(ip.split(".")[2]) if ipaddress.ip_address(ip) in NET else None
    except ValueError:
        return None


def logs(name):
    for f in glob.glob(os.path.join(out, "zeek", "*", name + ".log.gz")):
        for l in gzip.open(f, "rt"):
            if l.startswith("{"):
                yield json.loads(l)


rows = []
def emit(ts, typ, sig, src, dst, text):
    rows.append({"comp": args.comp or os.path.basename(out), "file": "_day", "window_start": int(ts // 60) * 60, "ts": ts,
                 "type": typ, "sig": json.dumps(sig), "src": src, "dst": dst, "text": text})

# B4: new services
first_host, first_svc = {}, {}
for r in logs("known_services"):
    h = r.get("host")
    if team(h) is None:
        continue
    k = (h, r.get("port_num"), r.get("port_proto"))
    first_host[h] = min(first_host.get(h, r["ts"]), r["ts"])
    if k not in first_svc or r["ts"] < first_svc[k][0]:
        first_svc[k] = (r["ts"], ",".join(r.get("service") or []) or "unknown")
for (h, port, proto), (ts, svc) in first_svc.items():
    if ts - first_host[h] >= 3600 and port not in COMMON and not (proto == "udp" and port >= 49152):
        emit(ts, "NEW-SERVICE", ["NEW-SERVICE", port, proto, svc], h, None,
             f"NEW-SERVICE {h}:{port}/{proto} service={svc} first offered at {hhmm(ts)} UTC, "
             f"{round((ts - first_host[h]) / 60)} min after this host's first service")

# B5: lateral movement and volume, one pass over conn.log
start = None
pairs = {}                      # (src, dst, port) -> [first_ts, count]
vol = collections.defaultdict(lambda: collections.defaultdict(int))   # src -> 10-min bucket -> bytes out
top = collections.defaultdict(collections.Counter)                     # (src, bucket) -> dst bytes
for r in logs("conn"):
    s, d, p, ts = r.get("id.orig_h"), r.get("id.resp_h"), r.get("id.resp_p"), r["ts"]
    start = ts if start is None else min(start, ts)
    ts_, td = team(s), team(d)
    if ts_ is not None and td is not None and p in ADMIN and r.get("conn_state") in ("SF", "S1", "S2", "S3", "RSTO", "RSTR"):
        k = (s, d, p)
        if k in pairs:
            pairs[k][0] = min(pairs[k][0], ts); pairs[k][1] += 1
        else:
            pairs[k] = [ts, 1]
    if ts_ is not None and td is None and r.get("orig_bytes"):
        b = int(ts // 600); vol[s][b] += r["orig_bytes"]; top[(s, b)][f"{d}:{p}"] += r["orig_bytes"]
for (s, d, p), (ts, n) in pairs.items():
    if ts - start >= 3600:
        cross = team(s) != team(d)
        emit(ts, "LATERAL", ["LATERAL", p, "cross-team" if cross else "same-team"], s, d,
             f"LATERAL {s} -> {d}:{p} ({ADMIN[p]}) first established admin connection between these team hosts at "
             f"{hhmm(ts)} UTC{' (different teams)' if cross else ''}; {n} such connections that day")
for s, buckets in vol.items():
    med = statistics.median(buckets.values()) if len(buckets) >= 6 else None
    for b, byt in buckets.items():
        if med is not None and byt >= 50e6 and byt > 20 * max(med, 1):
            dst, dbytes = top[(s, b)].most_common(1)[0]
            emit(b * 600, "VOLUME", ["VOLUME", dst.split(":")[1]], s, dst.split(":")[0],
                 f"VOLUME {s} sent {byt / 1e6:.0f} MB to non-team hosts in 10 min from {hhmm(b * 600)} UTC "
                 f"(its median {med / 1e6:.1f} MB per 10 min); top destination {dst} ({dbytes / 1e6:.0f} MB)")

os.makedirs(os.path.join(out, "events"), exist_ok=True)
with gzip.open(os.path.join(out, "events", "_day.jsonl.gz"), "wt") as g:
    g.writelines(json.dumps(r) + "\n" for r in sorted(rows, key=lambda r: r["ts"]))
print(f"day events: {collections.Counter(r['type'] for r in rows)}")
