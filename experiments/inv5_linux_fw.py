#!/usr/bin/env python3
"""Linux and firewall sections of the "inv5 Attack Timeline" dashboard. Rule-based, no model output.

linux_cmds.json  every command red ran through the cow-cctv web backdoor (/admin/api/debug/exec?cmd=, plain HTTP, so
                 the captures hold the command text), with its attack phase (regex below), first time, team hosts it ran
                 on and how often. Source: events_all.jsonl.gz (HTTP events).
firewall.json    per team and 5-minute step: connection attempts into the team from attacker hosts and from the
                 scoring engine, established vs blocked (no handshake: S0 / REJ / RSTOS0 / SH / SHR / OTH). Source:
                 fw_scan.py on each Mac's share of the conn.logs (fw_*.json). Attackers = actors.json (netmap red / c2,
                 attack-tool UA sources, AD-attack sources); scoring = flow_profile 'scoring-engine?' minus attackers —
                 approximate: some red rotating hosts also look like the scoring engine.
fw_ssh.json      attacker SSH attempts on each team's gateway (x.x.x.1) and whether any succeeded."""
import collections, datetime, glob, gzip, json, os, re, urllib.parse
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); D = os.path.join(HERE, "datasets", "v8")
iso = lambda t: datetime.datetime.fromtimestamp(t, datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
PHASES = [  # first match wins; order = how an intrusion usually unfolds
    ("Sabotage", r"\brm -rf|mv /home/udder/cow-cctv"),
    ("Reverse shell", r"mkfifo|/bin/sh -i|sh -i"),
    ("Lateral movement", r"ssh -t |\bnc 10\.|ssh .*@10\."),
    ("Account takeover", r"chpasswd|passwd "),
    ("Persistence", r">> ?\S*authorized_keys|corechk|crontab|systemctl enable"),
    ("Implant", r"imix|kkernel|wget |curl http://10\.198|chmod \+x"),
    ("Credential & secret hunting", r"/etc/shadow|/etc/passwd|bash_history|database\.(js|sqlite)|server\.key|authorized_keys|sshd?_config|smbmaintain|\.env\b"),
    ("Recon", r".*"),
]


def phase(cmd):
    return next(p for p, rx in PHASES if re.search(rx, cmd))


def main():
    out = os.path.join(D, "inv5_timeline"); code = open(os.path.abspath(__file__)).read()
    meta = [{"label": "inv5_linux_fw.py", "value": code, "type": "code", "lang": "python"}]
    cmds = {}
    for l in gzip.open(os.path.join(D, "invitationals5", "events_all.jsonl.gz"), "rt"):
        r = json.loads(l)
        if r["type"] != "HTTP" or "debug/exec" not in r["text"]:
            continue
        m = re.search(r" (?:GET|POST) (\S+)", r["text"])
        q = urllib.parse.parse_qs(urllib.parse.urlsplit("http://" + m[1]).query).get("cmd", [""])[0] if m else ""
        q = re.sub(r"\s+", " ", q).strip()
        if not q:
            continue
        c = cmds.setdefault(q, {"first": r["ts"], "hosts": set(), "teams": set(), "n": 0, "srcs": set()})
        c["first"] = min(c["first"], r["ts"]); c["hosts"].add(r["dst"]); c["teams"].add(int(r["dst"].split(".")[2])); c["n"] += 1; c["srcs"].add(r["src"])
    rows = [{"command": q[:200], "phase": phase(q), "first_at": iso(c["first"]), "first_utc": iso(c["first"])[11:16],
             "hosts": len(c["hosts"]), "teams": len(c["teams"]), "times": c["n"], "from": ", ".join(sorted(c["srcs"]))}
            for q, c in cmds.items()]
    rows.sort(key=lambda r: r["first_at"])
    json.dump({"rows": rows, "meta": meta + [{"label": "Backdoor", "value": "GET /admin/api/debug/exec?cmd=<shell command> on each team's .175 web server (cow-cctv app)"}]},
              open(os.path.join(out, "linux_cmds.json"), "w"))
    agg = collections.Counter()
    for f in glob.glob(os.path.join(out, "fw_m-*.json")):
        for b, tm, actor, k, n in json.load(open(f)):
            agg[(b, tm, actor, k)] += n
    fw = collections.defaultdict(lambda: {"est": 0, "blocked": 0, "other": 0})
    for (b, tm, actor, k), n in agg.items():
        if 100 <= tm <= 125:
            fw[(b, tm, actor)][k] += n
    acts = json.load(open(os.path.join(out, "activity.json")))["rows"]
    lo = min(r["bin_start"] for r in acts); hi = max(r["bin_start"] for r in acts)
    frows = [{"bin_start": iso(b), "team": tm, "actor": actor, "established": v["est"], "blocked": v["blocked"], "other": v["other"]}
             for (b, tm, actor), v in sorted(fw.items()) if lo <= iso(b) <= hi]
    json.dump({"rows": frows, "meta": meta + [{"label": "Blocked", "value": "connection never completed a handshake (Zeek conn_state S0, REJ, RSTOS0, SH, SHR, OTH)"}]},
              open(os.path.join(out, "firewall.json"), "w"))
    att = set(json.load(open(os.path.join(out, "actors.json")))["attackers"])
    ssh = collections.defaultdict(lambda: {"attempts": 0, "ok": 0, "first": None})
    for l in gzip.open(os.path.join(D, "invitationals5", "events_all.jsonl.gz"), "rt"):
        r = json.loads(l); d = r.get("dst") or ""
        if r["type"] == "SSH" and d.startswith("10.100.") and d.endswith(".1") and r.get("src") in att:
            s = ssh[int(d.split(".")[2])]; s["attempts"] += 1; s["ok"] += "auth_success=True" in r["text"]
            s["first"] = min(s["first"] or r["ts"], r["ts"])
    srows = [{"team": tm, "gateway": f"10.100.{tm}.1", "attempts": v["attempts"], "succeeded": v["ok"], "first_utc": iso(v["first"])[11:16]} for tm, v in sorted(ssh.items())]
    json.dump({"rows": srows, "meta": meta}, open(os.path.join(out, "fw_ssh.json"), "w"))
    print(f"linux_cmds {len(rows)} ({dict(collections.Counter(r['phase'] for r in rows))}); firewall rows {len(frows)}; gateway ssh rows {len(srows)}")


if __name__ == "__main__":
    main()
