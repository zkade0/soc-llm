#!/usr/bin/env python3
"""Per team and 5-minute step: attacker vs scoring-engine connection attempts INTO the team, and how many were
established vs blocked (S0 / REJ / RSTOS0 / SH / SHR = no handshake). Runs on a Mac's share of the conn.logs.
  ./fw_scan.py ~/wrccdc/<event>/zeek actors.json OUT.json"""
import collections, glob, gzip, json, os, re, sys
zeek, actors, out = os.path.expanduser(sys.argv[1]), sys.argv[2], sys.argv[3]
A = json.load(open(actors)); att, sco = set(A["attackers"]), set(A["scoring"])
EST = {"SF", "S1", "S2", "S3", "RSTO", "RSTR"}; BLOCK = {"S0", "REJ", "RSTOS0", "SH", "SHR", "OTH"}
team = lambda h: int(h.split(".")[2]) if h and h.startswith("10.100.") else None
c = collections.Counter()
for f in glob.glob(os.path.join(zeek, "*", "conn.log.gz")):
    for l in gzip.open(f, "rt"):
        if not l.startswith("{"):
            continue
        r = json.loads(l); s, d = r.get("id.orig_h"), r.get("id.resp_h"); tm = team(d)
        if tm is None or (s not in att and s not in sco) or r.get("ts") is None:
            continue
        st = r.get("conn_state"); k = "est" if st in EST else "blocked" if st in BLOCK else "other"
        c[(int(r["ts"] // 300) * 300, tm, "attacker" if s in att else "scoring", k)] += 1
json.dump([[*k, v] for k, v in c.items()], open(out, "w"))
print(out, len(c))
