#!/usr/bin/env python3
"""Merge the deep-pass scans (deep_scan.py, one per Mac) into per-host facts and report S3 / S4 / S5 + TCP/IP
fingerprinting results for one event (docs/DEEP-PREREG.md). Rule-based; runs on the laptop (small JSON only).

TCP/IP OS (passive, p0f-style): a host's initial TTL is the observed TTL rounded up to 32 / 64 / 128 / 255 (each
router on the way subtracts one). 128 -> Windows; 64 -> Linux / BSD / macOS (unix stack); 255 -> network device
(router / firewall OS, Solaris). A unix stack splits further by its SYN: window 65535 + window scale 6 -> macOS / BSD;
otherwise Linux. Server side (SYN-ACK) is used for hosts that only answer; both sides are kept.

  ./deep_report.py [--event invitationals5]   -> datasets/v8/deep/<event>_deep.json + printed report"""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import argparse, collections, csv, glob, json, os, re, sys
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
import zones

D = os.path.join(HERE, "datasets", "v8")


def ittl(t):
    return next(x for x in (32, 64, 128, 255) if t <= x)


def tcp_os(fps):
    """fps: {"ttl,win,mss,ws,sack,ts,df": packets} for one side -> (os, initial TTL, top fingerprint, share)."""
    if not fps:
        return None
    tot = sum(fps.values()); k, n = max(fps.items(), key=lambda kv: kv[1])
    ttl, win, mss, ws, sack, ts, df = map(int, k.split(","))
    it = ittl(ttl)
    os_ = {128: "windows", 255: "network device", 32: "unknown"}.get(it)
    if it == 64:
        os_ = "macos/bsd" if (win == 65535 and ws in (5, 6)) else "linux"
    return {"os": os_, "ittl": it, "hops": it - ttl, "fp": k, "share": round(n / tot, 2), "packets": tot}


def merge(ev):
    M = {"tcpfp": {}, "ja4": {}, "ja4s": {}, "ja4h": {}, "ja4ssh": {}, "sw": {}, "svc": {}, "files": []}
    for f in sorted(glob.glob(os.path.join(D, "deep", f"scan_{ev}_m*.json"))):
        d = json.load(open(f))
        for h, sides in d["tcpfp"].items():
            for side, fps in sides.items():
                c = M["tcpfp"].setdefault(h, {}).setdefault(side, collections.Counter()); c.update(fps)
        for key in ("ja4", "ja4h"):
            for h, m in d[key].items():
                for fp, (n, ex) in m.items():
                    e = M[key].setdefault(h, {}).setdefault(fp, [0, ex]); e[0] += n
        for key in ("ja4s", "ja4ssh"):
            for h, m in d[key].items():
                M[key].setdefault(h, collections.Counter()).update(m)
        for key in ("sw", "svc"):
            for h, rows in d[key].items():
                s = M[key].setdefault(h, set()); s.update(tuple(r) for r in rows)
        M["files"] += d["files"]
    return M


def ja4_names():
    names = {}
    for r in csv.DictReader(open(os.path.join(HERE, "deep", "ref", "ja4plus-mapping.csv"))):
        who = " / ".join(x for x in (r["Application"], r["Library"], r["Device"], r["OS"]) if x)
        for k in ("ja4", "ja4s", "ja4h", "ja4t"):
            if r.get(k):
                names[r[k]] = who
    return names


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--event", default="invitationals5"); a = ap.parse_args()
    ev = a.event; M = merge(ev); names = ja4_names()
    act = json.load(open(os.path.join(D, "inv5_timeline", "actors.json"))) if ev == "invitationals5" else {"attackers": [], "scoring": []}
    att, scor = set(act["attackers"]), set(act.get("scoring", []))
    hos = json.load(open(os.path.join(D, "hostos", f"{ev}_host_os.json")))["hosts"]
    who = lambda h: "attacker" if h in att else "scoring" if h in scor else "team" if zones.unit(h) is not None else "other"
    hosts = {}
    # --- TCP/IP OS ---
    for h, sides in M["tcpfp"].items():
        o, r = tcp_os(sides.get("orig")), tcp_os(sides.get("resp"))
        hosts.setdefault(h, {})["tcp"] = {"as_client": o, "as_server": r}
    print(f"== {ev}: deep pass (S3 JA4, S4 YARA, S5 inventory, TCP/IP fingerprints) ==\n")
    agree = collections.Counter(); conf = collections.Counter(); new = collections.Counter(); devs = []
    for h, x in hosts.items():
        t = x["tcp"]; best = t["as_server"] if zones.unit(h) is not None and t["as_server"] else t["as_client"] or t["as_server"]
        x["tcp_os"] = best["os"] if best else None
        if zones.unit(h) is None or not best:
            continue
        ho = hos.get(h, {}).get("os", "unknown")
        to = {"macos/bsd": "linux"}.get(best["os"], best["os"])  # host_os.py has no macOS class
        if ho == "unknown":
            new[best["os"]] += 1
        else:
            agree[to == ho] += 1; conf[(ho, best["os"])] += 1
        if best["os"] == "network device":
            devs.append((h, best["fp"], ho))
    th = [h for h in hosts if zones.unit(h) is not None and hosts[h]["tcp_os"]]
    print(f"TCP/IP OS: {len(hosts)} hosts fingerprinted, {len(th)} in team networks; by OS: "
          f"{dict(collections.Counter(hosts[h]['tcp_os'] for h in th))}")
    tot = agree[True] + agree[False]
    print(f"  vs host_os.py (banners / user agents), team hosts typed by both: {tot}, agree {agree[True]} "
          f"({agree[True] / max(tot, 1):.0%}); disagreements {dict((k, v) for k, v in conf.items() if {'macos/bsd': 'linux'}.get(k[1], k[1]) != k[0])}")
    print(f"  team hosts host_os.py left unknown, now typed: {sum(new.values())} {dict(new)}")
    print(f"  network devices (initial TTL 255) in team networks: {len(devs)} — e.g. {[d[0] for d in sorted(devs)[:8]]}")
    # --- JA4 (TLS client) ---
    fp_hosts = collections.defaultdict(lambda: collections.Counter())
    for h, m in M["ja4"].items():
        for fp, (n, ex) in m.items():
            fp_hosts[fp][who(h)] += 1
    red_only = {fp: c for fp, c in fp_hosts.items() if c["attacker"] >= 2 and c["team"] + c["scoring"] + c["other"] == 0}
    red_any = {fp: c for fp, c in fp_hosts.items() if c["attacker"] >= 1}
    print(f"\nJA4 (TLS clients): {len(fp_hosts)} distinct fingerprints from {len(M['ja4'])} hosts; known-app matches "
          f"{sum(1 for fp in fp_hosts if fp in names)}")
    print(f"  used by attacker hosts: {len(red_any)}; used ONLY by attacker hosts (>= 2 of them, no one else): {len(red_only)}")
    for fp, c in sorted(red_only.items(), key=lambda kv: -kv[1]["attacker"])[:8]:
        ex = next(e for h, m in M["ja4"].items() if fp in m for e in [m[fp][1]])
        print(f"    {fp}  {c['attacker']} attacker hosts  {names.get(fp, '')}  e.g. {ex[:3]}")
    # C2 TLS: clients talking TLS to the C2 servers
    c2 = {h for h in att if h.startswith("10.213.37.")}
    c2fp = collections.Counter()
    for h, m in M["ja4"].items():
        for fp, (n, ex) in m.items():
            if any(e.split(":")[0] in c2 for e in ex):
                c2fp[fp] += 1
    print(f"  TLS clients calling the C2 servers ({', '.join(sorted(c2)) or 'none'}): {dict(c2fp.most_common(5))}")
    # --- JA4H / JA4SSH ---
    hh = collections.defaultdict(collections.Counter)
    for h, m in M["ja4h"].items():
        for fp, (n, ua) in m.items():
            hh[(fp, ua[:60])][who(h)] += 1
    rh = [(k, c) for k, c in hh.items() if c["attacker"] >= 2 and c["team"] + c["scoring"] + c["other"] == 0]
    print(f"\nJA4H (HTTP clients): {len(hh)} (fingerprint, user agent) pairs; attacker-only (>= 2 attacker hosts): {len(rh)}")
    for (fp, ua), c in sorted(rh, key=lambda kv: -kv[1]["attacker"])[:6]:
        print(f"    {fp}  {c['attacker']} hosts  UA {ua!r}")
    ss = collections.Counter(); sr = collections.Counter()
    for k, m in M["ja4ssh"].items():
        s = k.split(">")[0]
        for fp, n in m.items():
            (sr if s in att else ss)[fp] += n
    print(f"JA4SSH (SSH session shapes): attacker sessions {sum(sr.values())}, others {sum(ss.values())}; top attacker: {sr.most_common(3)}")
    # --- S5: software + services ---
    sw_att = collections.Counter(); srv = collections.Counter(); eol = []
    for h, rows in M["sw"].items():
        for typ, name, ver, port in rows:
            if who(h) == "attacker" and typ.endswith("CLIENT"):
                sw_att[name] += 1
            if zones.unit(h) is not None and typ.endswith("SERVER"):
                srv[(typ.split("::")[0], name, ver[:40])] += 1
                hosts.setdefault(h, {}).setdefault("software", []).append(f"{typ.split('::')[0]} server {ver or name}")
    print(f"\nS5 software.log: attacker client software {dict(sw_att.most_common(8))}")
    print(f"  team server software (top): {[f'{k[1]} {k[2]} x{v}' for k, v in srv.most_common(8)]}")
    for h, rows in M["svc"].items():
        if zones.unit(h) is not None:
            hosts.setdefault(h, {})["services"] = sorted({f"{s or '?'}/{p}" for p, pr, s in rows})[:12]
    print(f"  known_services: {sum(1 for h in M['svc'] if zones.unit(h) is not None)} team hosts offer services")
    # --- S4: YARA ---
    hits = [f for f in M["files"] if f["yara"]]
    byh = collections.defaultdict(set)
    for f in hits:
        byh[f["sha256"]].add(f["dst"])
        for end, role in ((f["dst"], "received"), (f["src"], "sent")):
            hosts.setdefault(end, {}).setdefault("yara", []).append(f"{role} a file matching {', '.join(f['yara'][:2])} (sha256 {f['sha256'][:12]})")
    print(f"\nS4 YARA: {len(M['files'])} files extracted, {len(hits)} transfers hit ({len(byh)} distinct files)")
    for s, ds in byh.items():
        f = next(x for x in hits if x["sha256"] == s)
        print(f"    {s[:16]} {f['mime']:<22} {f['size']:>9} B  {f['src']} -> {len(ds)} hosts  {f['yara'][:3]}")
    # --- per-host JA4 facts (named apps; red-only fingerprints) ---
    for h, m in M["ja4"].items():
        top = sorted(m.items(), key=lambda kv: -kv[1][0])[:3]
        hosts.setdefault(h, {})["ja4"] = [{"fp": fp, "flows": n, "app": names.get(fp), "attacker_only": fp in red_only,
                                           "hosts_using": sum(fp_hosts[fp].values())} for fp, (n, ex) in top]
    out = os.path.join(D, "deep", f"{ev}_deep.json")
    json.dump({"event": ev, "hosts": hosts, "red_only_ja4": sorted(red_only), "yara_files": hits,
               "ja4_names": {fp: names[fp] for fp in fp_hosts if fp in names}}, open(out, "w"))
    print(f"\nwrote {out}: {len(hosts)} hosts")


if __name__ == "__main__":
    main()
