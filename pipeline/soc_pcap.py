#!/usr/bin/env python3
"""SOC-LLM on ANY packet capture (V8 G2): one command, from pcap to a findings report. Not tied to WRCCDC: you say which
address ranges you defend; everything else (inside / outside / direction, host types, fingerprints) follows from that.

  ./soc_pcap.py CAPTURE.pcap [MORE.pcap ...] --defended 192.168.1.0/24[,10.0.0.0/8] [--out DIR]
                [--classify http://HOST:8097] [--top 40] [--rules yara/]

Pipeline (all rule-based unless --classify is given):
  1. Zeek (ingest.zeek + deep/tcpfp.zeek + JA4+ scripts if deep/ja4src exists)   -> OUT/zeek/<capture>/*.log.gz
  2. events (60 s windows, events_lib)                                             -> OUT/events.jsonl.gz
  3. per-host facts: zone + direction (zones), whole-capture flow profile, host type from banners (host_os) and from
     the TCP/IP stack (deep_report.tcp_os), TLS / HTTP client fingerprints (JA4 / JA4H, FoxIO names), server software,
     offered services, AD attacks (ad_detect), beacon regularity / DNS / TLS habits (S6), YARA on extracted files
  4. findings: each with the evidence behind it                                    -> OUT/report.md, OUT/report.json
  5. --classify: the local 4B (qclassd) scores the top distinct events with the host facts attached (A5 / A6 style)
Needs `zeek` on PATH; `yara` CLI optional. Offline: no lookups leave the machine (IP owner from the bundled ASN table
if present)."""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import argparse, collections, glob, gzip, json, os, re, shutil, subprocess, sys, tempfile, urllib.request
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
TOOL = re.compile(r"(gobuster|sqlmap|WPScan|Nmap|Nikto|hydra|ffuf|feroxbuster|dirbuster|masscan|zgrab|nuclei|python-requests|curl|Wget|Go-http-client)", re.I)
NOISY_TOOL = {"curl", "wget", "python-requests", "go-http-client"}  # common in benign automation: reported, lower weight


def run_zeek(pcaps, zroot):
    ja4 = os.path.join(HERE, "deep", "ja4src", "zeek")
    scripts = [os.path.join(HERE, "ingest.zeek"), os.path.join(HERE, "deep", "tcpfp.zeek"), os.path.join(HERE, "deep", "arp.zeek")] + ([ja4] if os.path.isdir(ja4) else [])
    for p in pcaps:
        name = re.sub(r"\.(pcapng|pcap|cap)(\.gz)?$", "", os.path.basename(p)); zd = os.path.join(zroot, name)
        if os.path.exists(os.path.join(zd, ".done")):
            continue
        shutil.rmtree(zd, ignore_errors=True); os.makedirs(zd)
        if p.endswith(".gz"):
            g = subprocess.Popen(["gzip", "-dc", p], stdout=subprocess.PIPE)
            subprocess.run(["zeek", "-C", "-r", "-", *scripts, "LogAscii::use_json=T"], stdin=g.stdout, cwd=zd,
                           stdout=subprocess.DEVNULL, stderr=open(os.path.join(zd, "zeek.err"), "w"))
            g.stdout.close(); g.wait()
        else:
            subprocess.run(["zeek", "-C", "-r", os.path.abspath(p), *scripts, "LogAscii::use_json=T"], cwd=zd,
                           stdout=subprocess.DEVNULL, stderr=open(os.path.join(zd, "zeek.err"), "w"))
        for l in glob.glob(os.path.join(zd, "*.log")):
            subprocess.run(["gzip", "-f", l])
        open(os.path.join(zd, ".done"), "w").close()
        print(f"  zeek: {name}: {len(glob.glob(os.path.join(zd, '*.log.gz')))} logs", flush=True)


def recs_of(zd):
    r = collections.defaultdict(list)
    for f in glob.glob(os.path.join(zd, "*.log.gz")):
        r[os.path.basename(f)[:-7]] = [json.loads(l) for l in gzip.open(f, "rt", errors="replace") if l.startswith("{")]
    return r


def build_events(zroot, out, window=60):
    from events_lib import events
    n = 0
    with gzip.open(out, "wt") as g:
        for zd in sorted(glob.glob(os.path.join(zroot, "*"))):
            by = collections.defaultdict(lambda: collections.defaultdict(list))
            for name, rs in recs_of(zd).items():
                for r in rs:
                    if "ts" in r:
                        by[int(r["ts"] // window) * window][name].append(r)
            for w, wr in sorted(by.items()):
                for sig, text, ts in events(wr, window):
                    t = text.split(" ")
                    strip = lambda h: h.rsplit(":", 1)[0] if h.count(":") == 1 else h
                    src = strip(t[1]) if len(t) > 1 else None
                    dst = strip(t[3]) if len(t) > 3 and t[2] == "->" else None
                    g.write(json.dumps({"window_start": w, "ts": ts, "type": sig[0], "sig": json.dumps(sig), "src": src, "dst": dst,
                                        "text": text[:600]}) + "\n"); n += 1
    return n


def profiles(zroot):
    import flow_profile as fp
    src = collections.defaultdict(fp.new_agg)
    for f in glob.glob(os.path.join(zroot, "*", "conn.log.gz")):
        for l in gzip.open(f, "rt", errors="replace"):
            if l.startswith("{"):
                r = json.loads(l)
                if r.get("id.orig_h"):
                    fp.add(src[r["id.orig_h"]], r)
    return {s: fp.profile(s, d) for s, d in src.items() if d["flows"] >= 5}


RAT = re.compile(r"(teamviewer|anydesk|screenconnect|connectwise|splashtop|logmein|rustdesk|atera|netsupport|ngrok|remoteutilities)", re.I)
DROP = re.compile(r"\.(ps1|exe|dll|bat|cmd|vbs|js|hta|msi|scr|jar|zip|rar|7z|iso|lnk|sh|elf|bin)(\?|$)", re.I)
STD_PORTS = {80, 443, 8080, 8443, 53, 123, 993, 995, 465, 587, 22, 21}


def enterprise(zroot, zones):
    """Generic enterprise detectors (G2; written on MTA 2025-01-22 as the development capture, frozen before the
    held-out test): raw-IP HTTP, empty user agents, request-level beacons (keep-alive hides them from conn.log),
    file / script downloads by name, remote-access tools, TLS on non-standard ports, public IPs reached with no DNS
    lookup, and certificate failures grouped per server."""
    from beacon import beacon
    out = []
    for z in glob.glob(os.path.join(zroot, "*")):
        R = recs_of(z)
        resolved = {a for r in R.get("dns", []) for a in (r.get("answers") or []) if re.fullmatch(r"[\d.]+", str(a))}
        req = collections.defaultdict(list); rawip = collections.Counter(); noua = collections.Counter()
        for r in R.get("http", []):
            s, d, host, uri = r.get("id.orig_h"), r.get("id.resp_h"), r.get("host") or "", r.get("uri") or ""
            if zones.zone(s) != "defended" or zones.zone(d) != "internet":
                continue
            req[(s, d, host)].append(r["ts"])
            if re.fullmatch(r"[\d.]+(:\d+)?", host):
                rawip[(s, d)] += 1
            if not r.get("user_agent"):
                noua[(s, d)] += 1
            if DROP.search(uri.split("?")[0]) or DROP.search(uri) or "/get-file/" in uri:
                out.append((2, "file / script download", s, f"{r.get('method')} http://{host}{uri[:80]} from {d} ({r.get('response_body_len') or 0} B, "
                            f"UA {(r.get('user_agent') or 'none')[:40]!r})"))
            m = RAT.search(host + " " + (r.get("user_agent") or "") + " " + uri)
            if m:
                out.append((2, f"remote-access tool: {m[1].lower()}", s, f"{host or d}{uri[:60]} -> {d}"))
        for (s, d), n in rawip.items():
            out.append((2, "HTTP straight to a public IP (no domain name)", s, f"{n} requests to {d}"))
        for (s, d), n in noua.items():
            if n >= 3:
                out.append((2, "HTTP with no user agent", s, f"{n} requests to {d}"))
        for (s, d, host), ts in req.items():
            ts = sorted(ts)
            b = beacon(ts) if len(ts) >= 20 else None
            if b:
                out.append((2, "request-level beacon (HTTP)", s, f"{len(ts)} requests to {host or d} ({d}) every ~{b[1]:.0f} s ({b[0]})"))
        tls = collections.Counter(); tb = collections.Counter()
        for r in R.get("conn", []):
            s, d, p = r.get("id.orig_h"), r.get("id.resp_h"), r.get("id.resp_p")
            if zones.zone(s) == "defended" and zones.zone(d) == "internet":
                byt = (r.get("orig_bytes") or 0) + (r.get("resp_bytes") or 0)
                if r.get("service") in ("ssl", "http") and p not in STD_PORTS:
                    tls[(s, d, p, r.get("service"))] += 1; tb[(s, d, p, r.get("service"))] += byt
                if d not in resolved and byt > 10000 and r.get("proto") == "tcp":
                    tb[("nodns", s, d)] += byt
        for (s, d, p, svc), n in tls.items():
            out.append((2, f"{svc.upper()} on a non-standard port", s, f"{n} connections to {d}:{p}, {tb[(s, d, p, svc)] / 1e6:.1f} MB"))
        for k, byt in tb.items():
            if k[0] == "nodns":
                out.append((1, "public IP used with no DNS lookup in the capture", k[1], f"{byt / 1e6:.1f} MB with {k[2]}"))
        mac_ips = collections.defaultdict(set)
        for r in R.get("arp", []):
            mac_ips[r["mac"]].add(r["ip"])
            if r.get("macs_for_ip", 1) >= 2 and r.get("changed"):
                out.append((3, "ARP spoofing: an IP address claimed by more than one MAC", r["ip"],
                            f"now claimed by {r['mac']} (was {r.get('prev_mac')}), {r['n']} replies, {r.get('gratuitous', 0)} gratuitous"))
        vol = {r["ip"]: r["n"] for r in R.get("arp", [])}
        if len(vol) >= 3:
            import statistics
            med = statistics.median(vol.values())
            for ip, n in vol.items():
                if n >= 1000 and n >= 100 * med:
                    out.append((3, "ARP flood (spoofing / poisoning tool?)", ip, f"{n:,} ARP messages vs a typical {med:.0f} per host"))
        for mac, ips in mac_ips.items():
            if len(ips) >= 3:
                out.append((2, "one MAC answering for several IP addresses (ARP)", mac, ", ".join(sorted(ips)[:6])))
        bad = collections.Counter()
        for r in R.get("notice", []):
            if r.get("note") == "SSL::Invalid_Server_Cert":
                bad[(r.get("src") or r.get("id.orig_h"), r.get("dst") or r.get("id.resp_h"))] += 1
        for (s, d), n in bad.items():
            out.append((1, "TLS certificate failed validation", s, f"{n}x to {d}"))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0]); ap.add_argument("pcaps", nargs="+")
    ap.add_argument("--defended", required=True, help="comma-separated CIDRs you defend")
    ap.add_argument("--out"); ap.add_argument("--classify"); ap.add_argument("--top", type=int, default=40)
    ap.add_argument("--rules", default=os.path.join(HERE, "yara"))
    a = ap.parse_args()
    out = os.path.abspath(a.out or re.sub(r"\.(pcapng|pcap|cap)(\.gz)?$", "", os.path.basename(a.pcaps[0])) + "_soc")
    zroot = os.path.join(out, "zeek"); os.makedirs(zroot, exist_ok=True)
    zfile = os.path.join(out, "zones.json")
    json.dump({"name": "user network", "defended": [c.strip() for c in a.defended.split(",") if c.strip()], "unit": "network",
               "unit_label": "defended network", "known_infra": []}, open(zfile, "w"))
    os.environ["SOC_ZONES"] = zfile
    import zones, host_os, deep_scan, deep_report, ad_detect, s6_scan, s6
    print(f"[1/5] Zeek over {len(a.pcaps)} capture(s) -> {zroot}", flush=True)
    run_zeek(a.pcaps, zroot)
    print("[2/5] events", flush=True)
    evp = os.path.join(out, "events.jsonl.gz"); nev = build_events(zroot, evp)
    print(f"  {nev} events", flush=True)
    print("[3/5] host facts", flush=True)
    prof = profiles(zroot)
    host_os.scan(evp, os.path.join(out, "host_os.json")); hos = json.load(open(os.path.join(out, "host_os.json")))["hosts"]
    deep_scan.main(zroot, a.rules, os.path.join(out, "deep_scan.json")); ds = json.load(open(os.path.join(out, "deep_scan.json")))
    ad_detect.scan(zroot, os.path.join(out, "ad.json.gz")); ad = json.load(gzip.open(os.path.join(out, "ad.json.gz"), "rt"))
    s6_scan.main(zroot, os.path.join(out, "s6_part.json.gz")); b6 = s6.features([os.path.join(out, "s6_part.json.gz")])
    names = deep_report.ja4_names()
    tcp = {h: {side: deep_report.tcp_os(fps) for side, fps in sides.items()} for h, sides in ds["tcpfp"].items()}

    def tcp_best(h):
        t = tcp.get(h) or {}
        return (t.get("resp") if zones.zone(h) == "defended" else None) or t.get("orig") or t.get("resp")
    print("[4/5] findings", flush=True)
    F = []  # (severity 1-3, kind, host, evidence)
    for s, p in prof.items():
        if p["behavior"] in ("scan?", "flood/DoS?", "exfil?", "beacon/C2?"):
            F.append((2, f"behaviour: {p['behavior'].rstrip('?')}", s, f"{zones.describe(s)}; {p['flows']} flows to {p['dsts']} hosts "
                      f"on {p['ports']} ports, {p['est_frac']:.0%} established, {p['egress_MB']} MB out"))
    for z in glob.glob(os.path.join(zroot, "*")):
        R = recs_of(z)
        for r in R.get("notice", []):
            if r.get("note") == "SSL::Invalid_Server_Cert":
                continue  # grouped per server in enterprise()
            F.append((2, f"Zeek notice {r.get('note')}", r.get("src") or r.get("id.orig_h"), (r.get("msg") or "")[:160]))
        for r in R.get("http", []):
            m = TOOL.search(r.get("user_agent") or "")
            if m:
                F.append((1 if m[1].lower() in NOISY_TOOL else 2, f"tool user agent {m[1]}", r.get("id.orig_h"),
                          f"{r.get('method')} {r.get('host')}{(r.get('uri') or '')[:80]} UA {r.get('user_agent')[:60]!r}"))
    for f in ds["files"]:
        if f["yara"]:
            F.append((3, "YARA match on a transferred file", f["dst"], f"{f['src']} sent {f['mime']} {f['size']} B sha256 {f['sha256']} "
                      f"matching {', '.join(f['yara'][:4])}"))
    for r in ad:
        if r["kind"] in ("dcsync", "netlogon-pwset2", "kerberoast", "remote-exec", "coercion") or (r["kind"] == "netlogon-auth3" and r["n"] >= 50):
            F.append((3, f"Active Directory attack: {r['kind']}", r["src"], f"{r['n']} calls to {r['dst']} ({', '.join(r['details'])})"))
    for s, b in b6.items():
        if b["beacon_regularity"] >= 0.9 and b.get("beacon_kind"):
            F.append((2 if zones.zone(s) == "defended" else 1, "regular beacon", s, f"steady ~{b['beacon_period_s']:.0f} s interval to one "
                      f"service (regularity {b['beacon_regularity']:.2f}, {b['beacon_kind']}); active {b['active_hours']} h"))
        if b["dns_names"] >= 20 and b["dns_entropy"] >= 3.5:
            F.append((2, "random-looking DNS names (tunnelling / DGA?)", s, f"{b['dns_names']} names, mean label entropy {b['dns_entropy']} bits"))
    for h, x in hos.items():
        for m in x.get("mismatches", [])[:3]:
            F.append((2, "behaviour that does not fit the box", h, f"{x['os']} host: {m}"))
        t = tcp_best(h)
        if t and x["os"] != "unknown" and {"macos/bsd": "linux", "network device": "linux"}.get(t["os"], t["os"]) != x["os"]:
            F.append((1, "TCP/IP stack disagrees with banners", h, f"banners say {x['os']}, stack says {t['os']} (initial TTL {t['ittl']}, fp {t['fp']})"))
    for h, m in ds["ja4"].items():
        for fp, (n, ex) in m.items():
            if names.get(fp):
                F.append((1, f"TLS client identified: {names[fp]}", h, f"JA4 {fp}, {n} connections, e.g. {', '.join(ex[:3])}"))
    F += enterprise(zroot, zones)
    # correlation: an OUTSIDE host named by >= 2 independent kinds of finding -> one HIGH finding (the strongest cue
    # in an enterprise capture: e.g. raw-IP HTTP + script download + request beacon to the same server)
    peer = collections.defaultdict(set)
    for s, k, h, ev in F:
        for ip in set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", f"{h} {ev}")):
            if zones.zone(ip) == "internet":
                peer[ip].add(k.split(":")[0])
    for ip, ks in peer.items():
        if len(ks) >= 2:
            F.append((3, "outside host with several independent warning signs", ip, "; ".join(sorted(ks))))
    F = list(dict.fromkeys(F))  # identical rows (one per log line) collapse
    F.sort(key=lambda f: (-f[0], f[1], str(f[2])))
    # host inventory for defended hosts
    inv = {}
    for h in sorted({*hos, *(x for x in tcp if zones.zone(x) == "defended")}, key=lambda h: tuple(int(p) if p.isdigit() else 0 for p in h.split("."))):
        if zones.zone(h) != "defended":
            continue
        t = tcp_best(h); x = hos.get(h, {})
        inv[h] = {"banner_os": x.get("os"), "tcp_os": t and t["os"], "roles": x.get("roles", []),
                  "software": sorted({f"{n} {v}".strip() for typ, n, v, p in ds["sw"].get(h, []) if typ.endswith("SERVER")})[:4],
                  "services": sorted({f"{s or '?'}/{p}" for p, pr, s in ds["svc"].get(h, [])})[:8]}
    scored = []
    if a.classify:
        print(f"[5/5] local model scoring the top {a.top} distinct events via {a.classify}", flush=True)
        import a3
        from events_lib import priority
        seen = {}
        for l in gzip.open(evp, "rt"):
            e = json.loads(l)
            if e["sig"] not in seen:
                seen[e["sig"]] = e
        pick = sorted(seen.values(), key=lambda e: priority(json.loads(e["sig"]), e["text"]))[:a.top]

        def fact(h):
            if not h:
                return ""
            p = prof.get(h); t = tcp_best(h); x = hos.get(h, {})
            s = f"{h}: {zones.describe(h)}"
            if p:
                s += f"; whole capture: {p['flows']} flows to {p['dsts']} hosts on {p['ports']} ports, {p['est_frac']:.0%} established"
            if x.get("os", "unknown") != "unknown":
                s += f"; banners say {x['os']}"
            if t:
                s += f"; TCP/IP stack says {t['os']}"
            return s
        texts = []
        for e in pick:
            d = zones.direction(e["src"], e["dst"]) if e["src"] and e["dst"] else None
            texts.append(e["text"] + "\n[verified facts] " + " | ".join(x for x in (f"direction: {d}" if d else "", fact(e["src"]), fact(e["dst"])) if x))
        for i in range(0, len(texts), 20):
            body = json.dumps({"question": a3.QUESTION, "options": None, "menu": "D", "texts": texts[i:i + 20]}).encode()
            r = json.load(urllib.request.urlopen(urllib.request.Request(a.classify.rstrip("/") + "/classify", body, {"Content-Type": "application/json"}), timeout=900))
            for e, rr in zip(pick[i:i + 20], r["results"]):
                scored.append({"p": rr["probs"]["yes"] if rr["probs"] else 0.5, "text": e["text"]})
        scored.sort(key=lambda s: -s["p"])
    json.dump({"defended": a.defended, "events": nev, "findings": [dict(zip(("severity", "kind", "host", "evidence"), f)) for f in F],
               "inventory": inv, "model_scores": scored}, open(os.path.join(out, "report.json"), "w"), indent=1)
    sev = {3: "HIGH", 2: "MED", 1: "LOW"}
    with open(os.path.join(out, "report.md"), "w") as o:
        o.write(f"# SOC-LLM capture report\n\nCaptures: {', '.join(os.path.basename(p) for p in a.pcaps)}  \nDefended: {a.defended}  \n"
                f"Events: {nev:,}; hosts profiled: {len(prof):,}; defended hosts in inventory: {len(inv)}\n\n")
        o.write(f"## Findings ({len(F)}; {sum(f[0] == 3 for f in F)} high, {sum(f[0] == 2 for f in F)} medium)\n\n")
        grp = collections.defaultdict(list)
        for f in F:
            grp[(f[0], f[1])].append(f)
        for (s, k), fs in sorted(grp.items(), key=lambda kv: (-kv[0][0], -len(kv[1]))):
            o.write(f"- **{sev[s]} — {k}** ({len(fs)})\n")
            for f in fs[:5]:
                o.write(f"  - `{f[2]}` {f[3]}\n")
            if len(fs) > 5:
                o.write(f"  - … {len(fs) - 5} more in report.json\n")
        o.write("\n## Defended hosts\n\n| host | banners | TCP/IP stack | roles | server software | services |\n|---|---|---|---|---|---|\n")
        for h, x in list(inv.items())[:200]:
            o.write(f"| {h} | {x['banner_os'] or ''} | {x['tcp_os'] or ''} | {', '.join(x['roles'])} | {'; '.join(x['software'])} | {', '.join(x['services'])} |\n")
        if scored:
            o.write(f"\n## Local model (Qwen3.5-4B) — top events by P(malicious)\n\n")
            for s in scored[:20]:
                o.write(f"- {s['p']:.2f} `{s['text'][:160]}`\n")
    print(f"\n{len(F)} findings ({sum(f[0] == 3 for f in F)} high) -> {os.path.join(out, 'report.md')}")


if __name__ == "__main__":
    main()
