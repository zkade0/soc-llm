#!/usr/bin/env python3
"""Deep-pass scan (V8 S3/S4/S5 + TCP/IP fingerprints), one Mac's share. Stdlib only; runs ON each Mac over the logs
deep/deep1.sh wrote (~/v8/deep/<event>/<capture>/), plus the `yara` CLI over the extracted files.

Output (one JSON per Mac, merged by deep_report.py):
  tcpfp   host -> {"orig"|"resp": {"ttl,win,mss,ws,sack,ts,df": packets}}   SYN / SYN-ACK stack fingerprints
  ja4     src -> {ja4: [flows, example server names]}                       TLS client fingerprints
  ja4s    dst -> {ja4s: flows}                                              TLS server fingerprints
  ja4h    src -> {ja4h: [requests, example user agent]}                      HTTP client fingerprints
  ja4ssh  "src>dst" -> {ja4ssh: sessions}                                   SSH session-shape fingerprints
  sw      host -> [[type, name, version string, port]]                      software.log (S5)
  svc     host -> [[port, proto, service]]                                  known_services.log (S5)
  files   [{sha256, mime, size, src, dst, proto, name, ts, yara: [rules], pe: {...}}]   extracted files + YARA (S4)

  python3 deep_scan.py EVENT_DIR RULES_DIR OUT.json"""
import collections, glob, gzip, json, os, subprocess, sys


def logs(d, name):
    for f in sorted(glob.glob(os.path.join(d, "*", name + ".log.gz"))):
        cap = os.path.basename(os.path.dirname(f))
        with gzip.open(f, "rt", errors="replace") as fh:
            for l in fh:
                if l.startswith("{"):
                    try:
                        yield cap, json.loads(l)
                    except ValueError:
                        pass


def yara_rules(rd):
    """Rule files that compile alone with the externals signature-base expects (the rest are skipped, listed)."""
    ext = ["-d", "filename=x", "-d", "filepath=x", "-d", "extension=x", "-d", "filetype=x", "-d", "owner=x"]
    ok, bad = [], []
    for f in sorted(glob.glob(os.path.join(rd, "**", "*.yar"), recursive=True)):
        r = subprocess.run(["yara", "-w", *ext, f, os.devnull], capture_output=True, text=True)
        (ok if r.returncode == 0 else bad).append(f)
    return ext, ok, bad


def main(ev_dir, rules_dir, out):
    tcp = collections.defaultdict(lambda: {"orig": collections.Counter(), "resp": collections.Counter()})
    for _, r in logs(ev_dir, "tcpfp"):
        k = f"{r['ttl']},{r['win']},{r['mss']},{r['ws']},{int(r['sack'])},{int(r['tsopt'])},{int(r['df'])}"
        tcp[r["host"]]["orig" if r["is_orig"] else "resp"][k] += r["n"]
    ja4 = collections.defaultdict(dict); ja4s = collections.defaultdict(collections.Counter)
    for _, r in logs(ev_dir, "ssl"):
        s, d = r.get("id.orig_h"), r.get("id.resp_h")
        if r.get("ja4"):
            e = ja4[s].setdefault(r["ja4"], [0, []]); e[0] += 1
            sn = r.get("server_name") or f"{d}:{r.get('id.resp_p')}"
            if sn not in e[1] and len(e[1]) < 5:
                e[1].append(sn)
        if r.get("ja4s"):
            ja4s[d][r["ja4s"]] += 1
    ja4h = collections.defaultdict(dict)
    for _, r in logs(ev_dir, "http"):
        if r.get("ja4h"):
            e = ja4h[r.get("id.orig_h")].setdefault(r["ja4h"], [0, (r.get("user_agent") or "")[:120]]); e[0] += 1
    jssh = collections.defaultdict(collections.Counter)
    for _, r in logs(ev_dir, "ja4ssh"):
        if r.get("ja4ssh") and r["ja4ssh"] != "c0s0_c0s0_c0s0":
            jssh[f"{r.get('id.orig_h')}>{r.get('id.resp_h')}"][r["ja4ssh"]] += 1
    sw = collections.defaultdict(set)
    for _, r in logs(ev_dir, "software"):
        sw[r["host"]].add((r.get("software_type", ""), r.get("name", ""), r.get("unparsed_version", "")[:100], r.get("host_p") or 0))
    svc = collections.defaultdict(set)
    for _, r in logs(ev_dir, "known_services"):
        svc[r["host"]].add((r.get("port_num"), r.get("port_proto"), ",".join(r.get("service") or [])))
    # extracted files: files.log rows that carry an extracted name, then YARA over them
    pe = {r["id"]: r for _, r in logs(ev_dir, "pe")}
    files, paths = [], {}
    for cap, r in logs(ev_dir, "files"):
        x = r.get("extracted")
        if not x:
            continue
        p = os.path.join(ev_dir, cap, "extract_files", x)
        if not os.path.exists(p):
            continue
        fu = r.get("fuid") or r.get("id")
        ps = pe.get(fu, {})
        files.append({"sha256": r.get("sha256"), "mime": r.get("mime_type"), "size": r.get("seen_bytes"), "proto": r.get("source"),
                      "src": (r.get("tx_hosts") or [r.get("id.resp_h")])[0], "dst": (r.get("rx_hosts") or [r.get("id.orig_h")])[0],
                      "name": r.get("filename"), "ts": r.get("ts"), "cap": cap, "yara": [],
                      "pe": {k: ps.get(k) for k in ("machine", "compile_ts", "os", "subsystem", "is_exe", "is_64bit") if ps.get(k) is not None}})
        paths[p] = files[-1]
    ext, ok, bad = yara_rules(rules_dir)
    if paths and ok:
        lst = os.path.join(ev_dir, ".yara_targets"); open(lst, "w").write("\n".join(paths) + "\n")
        for chunk in range(0, len(ok), 40):  # many rule files per call; yara compiles them together
            r = subprocess.run(["yara", "-w", "-p", "4", *ext, *ok[chunk:chunk + 40], "--scan-list", lst], capture_output=True, text=True)
            for l in r.stdout.splitlines():
                rule, _, path = l.partition(" ")
                if path in paths and rule not in paths[path]["yara"]:
                    paths[path]["yara"].append(rule)
    json.dump({"tcpfp": {h: {k: dict(v) for k, v in d.items()} for h, d in tcp.items()},
               "ja4": ja4, "ja4s": {k: dict(v) for k, v in ja4s.items()}, "ja4h": ja4h,
               "ja4ssh": {k: dict(v) for k, v in jssh.items()},
               "sw": {h: sorted(v) for h, v in sw.items()}, "svc": {h: sorted(map(list, v), key=str) for h, v in svc.items()},
               "files": files, "yara_rule_files": len(ok), "yara_rule_files_skipped": len(bad)}, open(out, "w"))
    print(f"tcpfp hosts {len(tcp)}, ja4 srcs {len(ja4)}, ja4h srcs {len(ja4h)}, ja4ssh pairs {len(jssh)}, sw hosts {len(sw)}, "
          f"svc hosts {len(svc)}, files {len(files)} ({sum(1 for f in files if f['yara'])} YARA hits), rule files {len(ok)} ok / {len(bad)} skipped")


if __name__ == "__main__":
    main(*sys.argv[1:4])
