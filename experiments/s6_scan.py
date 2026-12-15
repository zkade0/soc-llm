#!/usr/bin/env python3
"""V8 S6 partial scan, ON each Mac over its share of one event's Zeek logs (~/wrccdc/<event>/zeek/*/). Stdlib only.
Per source host: DNS query names (tunnelling cues), TLS server-name habits, hours active, and the start times of its
busiest (dst, port) series (beacon confidence is computed after merging the three Macs' shares, in s6.py).

  python3 s6_scan.py ZEEK_DIR OUT.json.gz"""
import array, collections, glob, gzip, json, math, os, sys


def ent(s):
    c = collections.Counter(s); n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values()) if n else 0.0


def rows(d, name):
    for f in glob.glob(os.path.join(d, "*", name + ".log.gz")):
        try:
            with gzip.open(f, "rt", errors="replace") as fh:
                for l in fh:
                    if l.startswith("{"):
                        try:
                            yield json.loads(l)
                        except ValueError:
                            pass
        except (OSError, EOFError):
            pass


def main(zd, out):
    dns = collections.defaultdict(lambda: {"q": 0, "names": set(), "ent": 0.0, "nent": 0, "maxlab": 0, "nx": 0, "txt": 0})
    for r in rows(zd, "dns"):
        s, q = r.get("id.orig_h"), (r.get("query") or "").lower().rstrip(".")
        if not s or not q:
            continue
        d = dns[s]; d["q"] += 1
        if len(d["names"]) < 5000:
            d["names"].add(q)
        labs = q.split(".")
        if len(labs) >= 3 and not q.endswith((".arpa", ".local")):
            d["ent"] += ent(labs[0]); d["nent"] += 1; d["maxlab"] = max(d["maxlab"], len(labs[0]))
        d["nx"] += r.get("rcode_name") == "NXDOMAIN"; d["txt"] += r.get("qtype_name") == "TXT"
    tls = collections.defaultdict(lambda: {"n": 0, "nosni": 0, "selfsig": 0, "sni": set()})
    for r in rows(zd, "ssl"):
        s = r.get("id.orig_h")
        if not s:
            continue
        t = tls[s]; t["n"] += 1; sn = r.get("server_name")
        if sn:
            if len(t["sni"]) < 5000:
                t["sni"].add(sn.lower())
        else:
            t["nosni"] += 1
        t["selfsig"] += "self signed" in (r.get("validation_status") or "")
    hours = collections.defaultdict(set); ser = collections.defaultdict(lambda: collections.defaultdict(lambda: array.array("d")))
    for r in rows(zd, "conn"):
        s, ts = r.get("id.orig_h"), r.get("ts")
        if not s or ts is None:
            continue
        hours[s].add(int(ts // 3600))
        k = f"{r.get('id.resp_h')}:{r.get('id.resp_p')}"; m = ser[s]
        if k not in m and len(m) >= 2000:  # scanners: keep memory bounded (beacons use few series)
            continue
        a = m[k]
        if len(a) < 3000:
            a.append(ts)
    srcs = set(dns) | set(tls) | set(hours)
    res = {}
    for s in srcs:
        x = {}
        if s in dns:
            d = dns[s]; x["dns"] = [d["q"], sorted(d["names"])[:5000], d["ent"], d["nent"], d["maxlab"], d["nx"], d["txt"]]
        if s in tls:
            t = tls[s]; x["tls"] = [t["n"], t["nosni"], t["selfsig"], sorted(t["sni"])]
        if s in hours:
            x["hours"] = sorted(hours[s])
            top = sorted(ser[s].items(), key=lambda kv: -len(kv[1]))[:30]
            x["series"] = {k: [round(t, 1) for t in v] for k, v in top if len(v) >= 5}
        res[s] = x
    json.dump(res, gzip.open(out, "wt"))
    print(f"{zd}: {len(res)} sources (dns {len(dns)}, tls {len(tls)}, conn {len(hours)})")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
