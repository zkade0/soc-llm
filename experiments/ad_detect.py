#!/usr/bin/env python3
"""Active Directory attack detectors from Zeek's dce_rpc / kerberos / smb_mapping logs (docs/AD-PREREG.md).
Each Mac holds a share of every event's logs: `scan` runs per Mac, `merge` + `report` on the laptop.

  ./ad_detect.py scan ~/wrccdc/<event>/zeek OUT.json.gz      # per (src, dst, kind): count, first/last ts, details
  ./ad_detect.py report EVENT PART.json.gz [PART ...] [--base datasets]   # merged flags + attribution
Rules (fixed in AD-PREREG before any source was looked at):
  dcsync       drsuapi DRSGetNCChanges from a source outside the destination's own unit (a same-team DC replicating
               would be inside the team; the capture sees only traffic crossing into it)
  zerologon    >= 50 netlogon NetrServerAuthenticate3 from one source to one destination ("attempt"); "exploited" if
               the same pair also has NetrServerPasswordSet2
  coercion     efsrpc EfsRpcOpenFileRaw / EfsRpcEncryptFileSrv (PetitPotam), spoolss
               RpcRemoteFindFirstPrinterChangeNotification(Ex) (PrinterBug), from outside the unit
  remote-exec  IWbemServices ExecMethod / ExecQuery (WMI), svcctl CreateService* / StartService*, atsvc / ITaskSchedulerService
               task registration, from outside the unit
  recon        svcctl OpenSCManager / EnumServices*, srvsvc NetrShareEnum, samr / lsarpc enumeration (info only)
  kerberoast   TGS requests with an RC4 cipher (rc4-hmac / etype 23)
  admin-share  smb_mapping to ADMIN$ / C$ / <letter>$"""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import collections, glob, gzip, json, os, re, sys
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)


def kind_of(ep, op):
    ep = (ep or "").lower(); op = op or ""
    if ep == "drsuapi" and op == "DRSGetNCChanges":
        return "dcsync"
    if ep == "netlogon" and op == "NetrServerAuthenticate3":
        return "netlogon-auth3"
    if ep == "netlogon" and op == "NetrServerPasswordSet2":
        return "netlogon-pwset2"
    if (ep.startswith("efsrpc") and op in ("EfsRpcOpenFileRaw", "EfsRpcEncryptFileSrv")) or \
       (ep == "spoolss" and op.startswith("RpcRemoteFindFirstPrinterChangeNotification")):
        return "coercion"
    if (ep == "iwbemservices" and op in ("ExecMethod", "ExecQuery")) or (ep == "svcctl" and re.match(r"(Create|Start)Service", op)) \
            or (ep in ("atsvc", "itaskschedulerservice") and re.search(r"Register|JobAdd", op)):
        return "remote-exec"
    if (ep == "svcctl" and re.match(r"(OpenSCManager|EnumServices)", op)) or (ep == "srvsvc" and op == "NetrShareEnum") \
            or ep in ("samr", "lsarpc"):
        return "recon"
    return None


def scan(zeek, out):
    agg = {}
    def add(s, d, k, ts, det):
        x = agg.setdefault(f"{s}|{d}|{k}", {"src": s, "dst": d, "kind": k, "n": 0, "first": ts, "last": ts, "details": collections.Counter()})
        x["n"] += 1; x["first"] = min(x["first"], ts); x["last"] = max(x["last"], ts); x["details"][det] += 1
    rd = lambda f: (json.loads(l) for l in gzip.open(f, "rt") if l.startswith("{"))
    for f in glob.glob(os.path.join(zeek, "*", "dce_rpc.log.gz")):
        for r in rd(f):
            k = kind_of(r.get("endpoint"), r.get("operation"))
            if k:
                add(r["id.orig_h"], r["id.resp_h"], k, r["ts"], f"{r.get('endpoint')}/{r.get('operation')}")
    for f in glob.glob(os.path.join(zeek, "*", "kerberos.log.gz")):
        for r in rd(f):
            if r.get("request_type") == "TGS" and re.search(r"rc4|arcfour|23", str(r.get("cipher") or ""), re.I):
                add(r["id.orig_h"], r["id.resp_h"], "kerberoast", r["ts"], f"{r.get('service')} {r.get('cipher')}")
    for f in glob.glob(os.path.join(zeek, "*", "smb_mapping.log.gz")):
        for r in rd(f):
            share = (r.get("path") or "").split("\\")[-1].upper()
            if share == "ADMIN$" or re.fullmatch(r"[A-Z]\$", share):
                add(r["id.orig_h"], r["id.resp_h"], "admin-share", r["ts"], r.get("path"))
    for x in agg.values():
        x["details"] = dict(x["details"].most_common(5))
    json.dump(list(agg.values()), gzip.open(out, "wt"))
    print(f"{zeek}: {len(agg)} (src, dst, kind) groups -> {out}")


def report(event, parts, base):
    import zones
    m = {}
    for p in parts:
        for x in json.load(gzip.open(p, "rt")):
            key = (x["src"], x["dst"], x["kind"]); y = m.get(key)
            if y is None:
                m[key] = x
            else:
                y["n"] += x["n"]; y["first"] = min(y["first"], x["first"]); y["last"] = max(y["last"], x["last"])
                for k, v in x["details"].items():
                    y["details"][k] = y["details"].get(k, 0) + v
    outside = lambda s, d: zones.zone(d) != "defended" or zones.unit(s) != zones.unit(d)
    flags = []
    for (s, d, k), x in m.items():
        if k in ("dcsync", "coercion", "remote-exec") and outside(s, d):
            flags.append((s, d, k, x["n"], ""))
        elif k in ("kerberoast", "admin-share"):
            flags.append((s, d, k, x["n"], ""))
        elif k == "netlogon-auth3" and x["n"] >= 50:
            pw = m.get((s, d, "netlogon-pwset2"))
            flags.append((s, d, "zerologon exploited" if pw else "zerologon attempt", x["n"], f"pwset2 {pw['n']}" if pw else ""))
    # attribution: known red / c2 (netmap), attack-tool UAs (content_flags), scoring-engine-like profile, team, other
    nm = json.load(open(os.path.join(base, event, "netmap.json")))
    red = {n[0] for n in nm["nodes"] if n[1] in ("red", "c2")}
    cf = json.load(open(os.path.join(base, "v8", event, "content_flags.json"))) if os.path.exists(os.path.join(base, "v8", event, "content_flags.json")) else {}
    prof = {json.loads(l)["src"]: json.loads(l) for l in open(os.path.join(base, event, "flow_profiles.jsonl"))}
    def who(s):
        if s in red: return "KNOWN RED (netmap)"
        if cf.get(s, [0])[0]: return "attack-tool UA source"
        if zones.zone(s) == "defended": return f"defended host (team {zones.unit(s)})"
        b = prof.get(s, {}).get("behavior")
        return f"not previously known ({b or 'no profile'})"
    by_src = collections.defaultdict(list)
    for s, d, k, n, extra in flags:
        by_src[s].append((k, d, n, extra))
    print(f"== {event}: {len(flags)} flagged (src, dst, kind) from {len(by_src)} sources ==")
    kinds = collections.Counter(k for _, _, k, _, _ in flags)
    print(f"  by kind: {dict(kinds)}")
    for s, v in sorted(by_src.items(), key=lambda kv: -sum(n for _, _, n, _ in kv[1])):
        ks = collections.Counter(k for k, _, _, _ in v)
        print(f"  {s:<16} {who(s):<38} {dict(ks)}  -> {len({d for _, d, _, _ in v})} hosts, {sum(n for _, _, n, _ in v)} calls")
    return by_src, who


if __name__ == "__main__":
    if sys.argv[1] == "scan":
        scan(os.path.expanduser(sys.argv[2]), sys.argv[3])
    else:
        base = os.path.join(HERE, "datasets")
        report(sys.argv[2], sys.argv[3:], base)
