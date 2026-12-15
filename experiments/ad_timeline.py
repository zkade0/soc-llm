#!/usr/bin/env python3
"""Per-event timeline of AD attack activity (for the inv5 timeline chart): every DCSync / ZeroLogon / coercion /
remote-exec call (dce_rpc), every NTLM login with its account (ntlm), every WinRM / PSRP request (http), with time,
source and destination. Runs on each Mac's share; outputs JSON lines to merge.
  ./ad_timeline.py ~/wrccdc/<event>/zeek OUT.jsonl.gz"""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import glob, gzip, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ad_detect import kind_of

zeek, out = os.path.expanduser(sys.argv[1]), sys.argv[2]
rd = lambda f: (json.loads(l) for l in gzip.open(f, "rt") if l.startswith("{"))
with gzip.open(out, "wt") as o:
    w = lambda **k: o.write(json.dumps(k) + "\n")
    for f in glob.glob(os.path.join(zeek, "*", "dce_rpc.log.gz")):
        for r in rd(f):
            k = kind_of(r.get("endpoint"), r.get("operation"))
            if k or (r.get("endpoint") == "drsuapi"):
                w(ts=r["ts"], src=r["id.orig_h"], dst=r["id.resp_h"], kind=k or "drsuapi-other", op=f"{r.get('endpoint')}/{r.get('operation')}")
    for f in glob.glob(os.path.join(zeek, "*", "ntlm.log.gz")):
        for r in rd(f):
            w(ts=r["ts"], src=r["id.orig_h"], dst=r["id.resp_h"], kind="ntlm", user=r.get("username"), domain=r.get("domainname"), ok=r.get("success"))
    for f in glob.glob(os.path.join(zeek, "*", "http.log.gz")):
        for r in rd(f):
            ua = r.get("user_agent") or ""
            if "PSRP" in ua or "WinRM" in ua or r.get("id.resp_p") in (5985, 5986):
                w(ts=r["ts"], src=r["id.orig_h"], dst=r["id.resp_h"], kind="winrm", ua=ua[:40], uri=(r.get("uri") or "")[:40])
print(out)
