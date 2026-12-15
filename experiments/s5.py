#!/usr/bin/env python3
"""V8 S5 (second half): are the host roles the pipeline infers right? host_os.py guesses roles from event ports
(a destination port seen >= 3 times); Zeek's known_services.log records a service only after a completed handshake
AND a protocol analyzer confirming it on that port. Agreement per role on inv5's team hosts (deep pass), and the
roles host_os misses / invents. Laptop, small files.
  ./s5.py"""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import collections, glob, json, os, sys
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, HERE)
import zones
V8 = os.path.join(HERE, "datasets", "v8")
MAP = {"DNS": "DNS server", "DHCP": "DHCP server", "HTTP": "web server", "SSL": "web server", "SSH": "SSH server",
       "SMB": "SMB server", "KRB": "Kerberos (domain controller?)", "KRB_TCP": "Kerberos (domain controller?)",
       "LDAP": "LDAP (domain controller?)", "LDAP_TCP": "LDAP (domain controller?)", "SMTP": "mail server"}
hos = json.load(open(os.path.join(V8, "hostos", "invitationals5_host_os.json")))["hosts"]
ks = collections.defaultdict(set)
for f in glob.glob(os.path.join(V8, "deep", "scan_invitationals5_m*.json")):
    for h, rows in json.load(open(f))["svc"].items():
        if zones.unit(h) is not None:
            for p, pr, s in rows:
                for x in (s or "").split(","):
                    if x in MAP:
                        ks[h].add(MAP[x])
hosts = sorted(set(ks) | {h for h in hos if zones.unit(h) is not None})
print(f"== S5: host roles, inv5 team hosts ({len(hosts)}): host_os (event ports) vs Zeek known_services (confirmed) ==")
print(f"  {'role':<32}{'both':>6}{'host_os only':>14}{'Zeek only':>11}   agreement (Jaccard)")
tb = to = tz = 0
for r in sorted(set(MAP.values())):
    b = sum(1 for h in hosts if r in ks[h] and r in hos.get(h, {}).get("roles", []))
    o = sum(1 for h in hosts if r not in ks[h] and r in hos.get(h, {}).get("roles", []))
    z = sum(1 for h in hosts if r in ks[h] and r not in hos.get(h, {}).get("roles", []))
    tb += b; to += o; tz += z
    print(f"  {r:<32}{b:>6}{o:>14}{z:>11}   {b / max(1, b + o + z):.2f}")
print(f"  {'all roles':<32}{tb:>6}{to:>14}{tz:>11}   {tb / max(1, tb + to + tz):.2f}")
print("  host_os lists at most 4 roles per host (top by count, >= 3 events); 'Zeek only' = a confirmed service it missed.")
