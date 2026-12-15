#!/usr/bin/env python3
"""What protocol actually ran on the web/Splunk ports, by who was on the other end: would a firewall rule "only HTTP on
80, only TLS on 443" (protocol enforcement, e.g. App-ID) have blocked the red team's C2, and what would it break?
  port_protocols.py --zeek ~/wrccdc/invitationals5/zeek --netmap viewer-v6/data/invitationals5.json [--team-net 10.100.0.0/16]
Per connection to a watched port (from conn.log uids): http1 = in http.log with a real HTTP/1.x method, h2c = HTTP/2
cleartext preface (`PRI *`), tls = in ssl.log, other = client sent payload but neither, empty = no client payload."""
import argparse, collections, glob, gzip, ipaddress, json, os

PORTS = {80: "http", 443: "https", 8080: "http-alt", 8443: "https-alt", 8000: "splunk web", 8089: "splunk mgmt",
         9997: "splunk forwarder"}
a = argparse.ArgumentParser()
a.add_argument("--zeek", required=True)
a.add_argument("--netmap", required=True)
a.add_argument("--team-net", default="10.100.0.0/16")
args = a.parse_args()
NET = ipaddress.ip_network(args.team_net)
role = {n[0]: n[1] for n in json.load(open(args.netmap))["nodes"]}


def who(ip):
    try:
        if ipaddress.ip_address(ip) in NET:
            return "team"
    except ValueError:
        return "?"
    return role.get(ip) or ("internet" if not ipaddress.ip_address(ip).is_private else "other")


def rows(d, name, need=None):
    f = os.path.join(d, name + ".log.gz")
    if os.path.exists(f):
        for l in gzip.open(f, "rt"):
            if l.startswith("{") and (need is None or need in l):
                yield json.loads(l)


C = collections.Counter()           # (port, direction, other-side role, protocol) -> connections
ex = {}
for d in sorted(glob.glob(os.path.join(args.zeek, "*"))):
    http = {r["uid"]: r.get("method") for r in rows(d, "http")}
    tls = {r["uid"] for r in rows(d, "ssl")}
    for r in rows(d, "conn", '"proto":"tcp"'):
        p = r.get("id.resp_p")
        if p not in PORTS:
            continue
        s, t = who(r["id.orig_h"]), who(r["id.resp_h"])
        if s != "team" and t != "team":
            continue
        direction, other = ("in", s) if t == "team" else ("out", t)
        m = http.get(r["uid"])
        proto = ("h2c" if m == "PRI" else "http1") if r["uid"] in http else "tls" if r["uid"] in tls else \
                "other" if r.get("orig_bytes") else "empty"
        k = (p, direction, other, proto); C[k] += 1
        if proto == "other" and k not in ex:
            ex[k] = f'{r["id.orig_h"]} -> {r["id.resp_h"]}:{p} {r.get("orig_bytes")}B/{r.get("resp_bytes")}B {r.get("history")}'

print("port  dir  other-side    " + "".join(f"{x:>11}" for x in ("http1", "h2c", "tls", "other", "empty")) + "  other% of payload conns")
for (p, dr, o) in sorted({k[:3] for k in C}, key=lambda k: (k[0], k[1], -sum(C[k + (x,)] for x in ("http1", "h2c", "tls", "other")))):
    v = [C[(p, dr, o, x)] for x in ("http1", "h2c", "tls", "other", "empty")]
    if sum(v[:4]) < 20:
        continue
    wrong = v[1] + v[3] + (v[2] if p in (80, 8080, 8000) else v[0] if p in (443, 8443) else 0)
    print(f"{p:<5} {dr:<4} {o:<13}" + "".join(f"{x:>11,}" for x in v) + f"  {wrong / max(1, sum(v[:4])):.1%} not the port's protocol")
print("\nexamples of 'other' (payload, no HTTP or TLS):")
for k, e in sorted(ex.items(), key=lambda kv: -C[kv[0]])[:12]:
    print(f"  {k[0]} {k[1]} {k[2]} x{C[k]:,}: {e}")
