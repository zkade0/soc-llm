#!/usr/bin/env python3
"""Host typing + "behaviour that doesn't fit the box" (docs/HOSTOS-PREREG.md). Passive, from the event stream.

TYPE (what the box IS) — evidence credited to the correct end of each connection:
  strong  SSH SERVER banner (OpenSSH_x Ubuntu / Debian / FreeBSD; OpenSSH_for_Windows), OS-update client traffic
          (Debian APT-HTTP -> linux; Windows-Update-Agent / Microsoft-CryptoAPI / BITS / Delivery-Optimization -> windows),
          OS connectivity checks (msftncsi / msftconnecttest -> windows; connectivity-check.ubuntu.com -> linux)
  medium  SERVING Windows protocols (SMB/NTLM/Kerberos/DCE_RPC/RDP as the destination -> windows; Samba also serves
          SMB, hence medium)
  weak    browser user agents (Windows NT / X11; Linux / Macintosh) — easy to fake
MISMATCH (what the box DOES as a client, never used for typing):
  a windows-typed box opening SSH with a Linux/Go/libssh/paramiko client, or making curl/wget/python HTTP requests
  a linux-typed box acting as a Windows-protocol CLIENT (NTLM / Kerberos / DCE_RPC / SMB / RDP / WinRM 5985-5986)
ROLES (served services): DNS / DHCP / web / SSH / SMB / domain controller (Kerberos + LDAP served).

  ./host_os.py scan EVENTS_ALL.jsonl.gz OUT.json        # one event's events_all -> per-host type, evidence, mismatches
  ./host_os.py report OUT.json [OUT.json ...]           # coverage, type mix, mismatch flags (real hosts)
  ./host_os.py plant OUT.json [--seeds 10]              # planted wrong-OS activity into typed real hosts -> recall"""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import collections, gzip, json, os, random, re, sys
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
import zones

W = {"strong": 5.0, "medium": 2.0, "weak": 0.5}
WIN_SVC = {"NTLM", "KERBEROS", "DCE_RPC", "SMB", "RDP"}
ROLE_PORT = {53: "DNS server", 67: "DHCP server", 80: "web server", 443: "web server", 22: "SSH server",
             445: "SMB server", 88: "Kerberos (domain controller?)", 389: "LDAP (domain controller?)", 25: "mail server"}


def _port(hp):
    m = re.search(r":(\d+)$", hp or "")
    return int(m[1]) if m else None


def evidence(ev):
    """[(host, os, strength, why)] typing evidence and [(host, kind, why, dst, ts)] client behaviour from one event."""
    t, s, d, ts = ev.get("type"), ev.get("src"), ev.get("dst"), ev.get("ts")
    x = ev.get("text") or ""
    typ, beh = [], []
    if t == "SSH":
        m = re.search(r"server=SSH-[\d.]+-(\S+(?: \S+)?)", x)
        if m:
            b = m[1]
            if "for_Windows" in b:
                typ.append((d, "windows", "strong", f"SSH server banner {b}"))
            else:
                distro = re.search(r"(Ubuntu|Debian|Raspbian|FreeBSD|CentOS|Red ?Hat|Fedora|Alpine)", b, re.I)
                if distro or b.startswith("OpenSSH"):
                    typ.append((d, "linux", "strong" if distro else "medium", f"SSH server banner {b}"))
        m = re.search(r"client=SSH-[\d.]+-(\S+)", x)
        if m:
            beh.append((s, "ssh-client", m[1], d, ts))
    elif t == "HTTP":
        ua = (re.search(r"user_agent=(.*?)(?: request_body_len=|$)", x) or [None, ""])[1]
        if re.search(r"Debian APT-HTTP", ua):
            typ.append((s, "linux", "strong", "APT package updates"))
        elif re.search(r"Windows-Update-Agent|Microsoft-CryptoAPI|Microsoft BITS|Microsoft-Delivery-Optimization", ua):
            typ.append((s, "windows", "strong", f"Windows update/cert client ({ua.split('/')[0]})"))
        elif re.search(r"Windows NT \d", ua):
            typ.append((s, "windows", "weak", "Windows browser user agent"))
        elif re.search(r"X11; .*Linux|Ubuntu", ua):
            typ.append((s, "linux", "weak", "Linux browser user agent"))
        elif re.search(r"Macintosh|Mac OS X", ua):
            typ.append((s, "mac", "weak", "macOS browser user agent"))
        if re.match(r"(curl|Wget|python-requests|python-urllib|Go-http-client|libwww-perl)", ua):
            beh.append((s, "unix-http-tool", ua[:40], d, ts))
    elif t == "DNS":
        if re.search(r"query=\S*(msftncsi|msftconnecttest)\.com", x):
            typ.append((s, "windows", "strong", "Windows connectivity check (NCSI)"))
        elif re.search(r"query=\S*connectivity-check\.ubuntu\.com|query=\S*(archive|security)\.ubuntu\.com", x):
            typ.append((s, "linux", "strong", "Ubuntu connectivity/update lookups"))
    if t in WIN_SVC:
        typ.append((d, "windows", "medium", f"serves {t}"))
        beh.append((s, "windows-protocol-client", t, d, ts))
    if t == "CONN-SUMMARY" and re.search(r"top ports (5985|5986)/tcp", x):
        beh.append((s, "windows-protocol-client", "WinRM", d, ts))
    return typ, beh


def scan(path, out_path):
    score = collections.defaultdict(lambda: collections.defaultdict(float))
    why = collections.defaultdict(lambda: collections.Counter())
    beh = collections.defaultdict(list); served = collections.defaultdict(collections.Counter)
    domains = collections.defaultdict(collections.Counter); n = 0
    for l in gzip.open(path, "rt"):
        ev = json.loads(l); n += 1
        typ, b = evidence(ev)
        for h, os_, st, w in typ:
            if h and zones.zone(h) == "defended":
                score[h][os_] += W[st]; why[h][f"{os_}: {w}"] += 1
        for h, kind, detail, dst, ts in b:
            if h and zones.zone(h) == "defended" and len(beh[h]) < 400:
                beh[h].append((kind, detail, dst, ts))
        d = ev.get("dst"); p = _port((ev.get("text") or "").split(" -> ")[1].split(" ")[0] if " -> " in (ev.get("text") or "") else "")
        if d and zones.zone(d) == "defended" and p in ROLE_PORT:
            served[d][ROLE_PORT[p]] += 1
        m = re.search(r"domainname=(\S+)", ev.get("text") or "")
        if m and d:
            domains[d][m[1]] += 1
    hosts = {}
    for h in set(score) | set(beh) | set(served):
        sc = score.get(h, {}); tot = sum(sc.values())
        os_, top = (max(sc.items(), key=lambda kv: kv[1]) if sc else ("unknown", 0.0))
        share = top / tot if tot else 0
        conf = 0.0 if not tot else min(0.99, share * (1 - 0.5 ** (top / W["strong"])))  # more + stronger evidence -> higher
        hosts[h] = {"os": os_ if conf >= 0.3 else "unknown", "os_guess": os_, "confidence": round(conf, 2),
                    "evidence": [w for w, _ in why[h].most_common(4)],
                    "roles": [r for r, c in served[h].most_common(4) if c >= 3],
                    "domain": domains[h].most_common(1)[0][0] if domains[h] else None,
                    "client_behaviour": beh.get(h, [])}
    for h, x in hosts.items():
        x["mismatches"] = mismatches(x)
    json.dump({"source": os.path.basename(path), "events": n, "hosts": hosts}, open(out_path, "w"))
    print(f"{path}: {n:,} events, {len(hosts)} defended hosts, typed {sum(x['os'] != 'unknown' for x in hosts.values())}")


LINUXY_SSH = re.compile(r"^(OpenSSH_[\d.]+p?\d*$|OpenSSH_.*(Ubuntu|Debian)|Go|libssh|paramiko|AsyncSSH|dropbear|JSCH)", re.I)


def mismatches(x):
    """Client behaviour that does not fit the box's type (rule fixed in HOSTOS-PREREG)."""
    out = []
    if x["os"] == "windows":
        for kind, detail, dst, ts in x["client_behaviour"]:
            if kind == "ssh-client" and LINUXY_SSH.search(detail):
                out.append(f"Windows box opened SSH with a Linux/tool client ({detail}) to {dst}")
            elif kind == "unix-http-tool":
                out.append(f"Windows box made {detail.split('/')[0]} requests to {dst}")
    elif x["os"] == "linux":
        for kind, detail, dst, ts in x["client_behaviour"]:
            if kind == "windows-protocol-client" and dst and zones.zone(dst) == "defended":
                out.append(f"Linux box acted as a {detail} client to {dst}")
    return sorted(set(out))[:10]


def report(paths):
    for p in paths:
        o = json.load(open(p)); H = o["hosts"]
        mix = collections.Counter(x["os"] for x in H.values())
        flagged = {h: x for h, x in H.items() if x["mismatches"]}
        print(f"== {o['source']}: {len(H)} defended hosts | {dict(mix)} | mismatch flagged {len(flagged)} "
              f"({len(flagged) / max(1, len(H)):.1%}) ==")
        for h, x in sorted(flagged.items(), key=lambda kv: -len(kv[1]["mismatches"]))[:10]:
            print(f"  {h:<16} {x['os']} ({x['confidence']:.2f}; {'; '.join(x['evidence'][:2])})")
            for m in x["mismatches"][:3]:
                print(f"      - {m}")


def plant(path, seeds=10):
    """Wrong-OS activity planted into typed real hosts (confidence >= 0.6): k = 1 / 3 events to defended neighbours.
    Tests the plumbing + the typing coverage it relies on; real-host flag rate is the meaningful number."""
    o = json.load(open(path)); H = o["hosts"]
    typed = [h for h, x in H.items() if x["os"] in ("windows", "linux") and x["confidence"] >= 0.6]
    defended = list(H); res = []
    for seed in range(seeds):
        for k in (1, 3):
            rnd = random.Random(f"hostos/{o['source']}/{seed}/{k}")
            if not typed:
                break
            h = rnd.choice(typed); x = dict(H[h]); x["client_behaviour"] = list(x["client_behaviour"])
            for dst in rnd.sample([y for y in defended if y != h], min(k, len(defended) - 1)):
                if x["os"] == "windows":
                    x["client_behaviour"].append(("ssh-client", rnd.choice(["libssh_0.10.6", "Go", "paramiko_3.4.0", "OpenSSH_9.6p1"]), dst, 0))
                else:
                    x["client_behaviour"].append(("windows-protocol-client", rnd.choice(["NTLM", "SMB", "DCE_RPC", "WinRM"]), dst, 0))
            res.append({"seed": seed, "k": k, "os": x["os"], "caught": bool(mismatches(x))})
    real = sum(bool(x["mismatches"]) for x in H.values())
    print(f"{o['source']}: typed hosts (conf >= 0.6) {len(typed)} of {len(H)} | planted recall "
          f"{sum(r['caught'] for r in res)}/{len(res)} | real hosts flagged {real} ({real / max(1, len(H)):.1%})")
    return res


if __name__ == "__main__":
    m = sys.argv[1]
    if m == "scan":
        scan(sys.argv[2], sys.argv[3])
    elif m == "report":
        report(sys.argv[2:])
    elif m == "plant":
        plant(sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 10)
