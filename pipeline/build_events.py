#!/usr/bin/env python3
"""Turn a Zeek JSON log directory into one short, human-readable line per security-relevant event, for the LLM.
Application logs (http, ssh, ftp, smtp, ntlm, kerberos, rdp, ldap, dce_rpc, notice) -> one line per record;
dns -> one line per distinct (client, query, type); weird -> per distinct (name, src, dst);
conn -> aggregated per (src, dst, port, proto): count, bytes, states (where scans / brute force show up).
Usage: build_events.py ZEEK_DIR > events.txt      (stdlib only)
"""
import collections, json, os, sys

d = sys.argv[1]


def rows(name):
    p = os.path.join(d, name + ".log")
    if os.path.exists(p):
        for line in open(p):
            if line.startswith("{"):
                yield json.loads(line)


def g(r, *keys):  # compact "k=v" for the fields that are present
    return " ".join(f"{k.split('.')[-1]}={r[k]}" for k in keys if r.get(k) not in (None, "", "-", []))


def src(r):
    return f"{r.get('id.orig_h')}:{r.get('id.orig_p')} -> {r.get('id.resp_h')}:{r.get('id.resp_p')}"


out = []
for r in rows("http"):
    out.append(f"HTTP {src(r)} {r.get('method','')} {r.get('host','')}{r.get('uri','')} " +
               g(r, "status_code", "user_agent", "request_body_len", "response_body_len", "resp_mime_types"))
for r in rows("ssh"):
    out.append(f"SSH {src(r)} " + g(r, "auth_success", "auth_attempts", "client", "server", "direction"))
for name in ("ftp", "smtp", "ntlm", "kerberos", "rdp", "ldap_search", "dce_rpc", "notice"):
    keep = {"ftp": ("user", "command", "arg", "reply_code", "reply_msg"),
            "smtp": ("helo", "mailfrom", "rcptto", "subject", "user_agent", "last_reply"),
            "ntlm": ("username", "hostname", "domainname", "success"),
            "kerberos": ("request_type", "client", "service", "success", "error_msg"),
            "rdp": ("cookie", "result", "security_protocol"),
            "ldap_search": ("base_object", "filter", "result"),
            "dce_rpc": ("endpoint", "operation", "named_pipe"),
            "notice": ("note", "msg", "sub")}[name]
    for r in rows(name):
        out.append(f"{name.upper()} {src(r)} " + g(r, *keep))

seen = set()
for r in rows("dns"):
    k = (r.get("id.orig_h"), r.get("query"), r.get("qtype_name"))
    if k not in seen and r.get("query"):
        seen.add(k)
        out.append(f"DNS {r.get('id.orig_h')} -> {r.get('id.resp_h')} query={r.get('query')} " + g(r, "qtype_name", "rcode_name", "answers"))

weird = collections.Counter((r.get("name"), r.get("id.orig_h"), r.get("id.resp_h")) for r in rows("weird"))
for (name, a, b), n in weird.items():
    out.append(f"WEIRD {a} -> {b} name={name} count={n}")

conns = collections.defaultdict(lambda: {"n": 0, "ob": 0, "rb": 0, "states": collections.Counter(), "svc": set()})
for r in rows("conn"):
    c = conns[(r.get("id.orig_h"), r.get("id.resp_h"), r.get("id.resp_p"), r.get("proto"))]
    c["n"] += 1; c["ob"] += r.get("orig_bytes") or 0; c["rb"] += r.get("resp_bytes") or 0
    c["states"][r.get("conn_state")] += 1
    if r.get("service"): c["svc"].add(r["service"])
for (a, b, p, proto), c in conns.items():
    st = ",".join(f"{s}:{n}" for s, n in c["states"].most_common(3))
    out.append(f"CONN {a} -> {b}:{p}/{proto} conns={c['n']} orig_bytes={c['ob']} resp_bytes={c['rb']} states={st}"
               + (f" service={','.join(sorted(c['svc']))}" if c["svc"] else ""))

print("\n".join(l.replace("\n", " ")[:600] for l in out))
print(f"{len(out)} events from {d}", file=sys.stderr)
