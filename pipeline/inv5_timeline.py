#!/usr/bin/env python3
"""inv5 malicious-activity timeline for the "inv5 Attack Timeline" dashboard. Rule-based, no model output.

Attackers = netmap red / c2 nodes + attack-tool user-agent sources (content_flags) + AD-attack sources (ad_detect:
DCSync, ZeroLogon password reset, >= 50 netlogon authenticate attempts to one DC).
Inputs: datasets/v8/invitationals5/events_all.jsonl.gz, datasets/v8/ad_timeline/tl_*_inv5.jsonl.gz (ad_timeline.py on
each Mac's share of the Zeek logs), netmap.json, content_flags.json.
Outputs (JSON {rows, meta}): datasets/v8/inv5_timeline/activity.json (5-minute bins x category),
dc_chain.json (per domain controller: each DCSync burst and ZeroLogon reset), activity_detail.json (bin x category x
team x attacker host).
NTLM logins count only from attacker hosts as Administrator or as a machine account (name ending in $): the
moomoo / ceo logins (~19k) are the scoring engine's checks."""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import collections, datetime, glob, gzip, json, os, re, sys
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
D = os.path.join(HERE, "datasets"); E = "invitationals5"; BIN = 300
STAGE = {"Scanning from attacker hosts": "Recon", "Web attack tools (gobuster/sqlmap/WPScan/Nmap)": "Recon",
         "Exploit payloads in web requests": "Initial access", "SSH attempts by attackers": "Initial access",
         "SSH logins by attackers": "Initial access", "Zeek attack notices": "Initial access",
         "ZeroLogon attempts": "Credential theft", "ZeroLogon DC password reset": "Credential theft",
         "DCSync (password hash dump)": "Credential theft", "Logins as a DC machine account": "Credential theft",
         "Administrator logins by attackers": "Lateral movement", "Remote PowerShell (WinRM) by attackers": "Lateral movement",
         "Coercion / remote execution": "Lateral movement", "Executables pushed from C2": "Command & control",
         "Team hosts calling C2 (beacons)": "Command & control"}
TOOL = re.compile(r"user_agent=\S*(gobuster|sqlmap|WPScan|Nmap|Nikto|hydra|Fuzz|ffuf|feroxbuster)", re.I)
EXPL = re.compile(r"(UNION.{0,6}SELECT|/etc/passwd|xp_cmdshell|\.\./\.\./|<script>|cmd=|/bin/sh|wget\+http|curl\+http)", re.I)
iso = lambda t: datetime.datetime.fromtimestamp(t, datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def main():
    nm = json.load(open(os.path.join(D, E, "netmap.json")))
    red = {n[0] for n in nm["nodes"] if n[1] == "red"}; c2 = {n[0] for n in nm["nodes"] if n[1] == "c2"}
    tools = {s for s, c in json.load(open(os.path.join(D, "v8", E, "content_flags.json"))).items() if c[0] > 0}
    ad = [json.loads(l) for f in sorted(glob.glob(os.path.join(D, "v8", "ad_timeline", "tl_*_inv5.jsonl.gz"))) for l in gzip.open(f, "rt")]
    au3 = collections.Counter((r["src"], r["dst"]) for r in ad if r["kind"] == "netlogon-auth3")
    adsrc = {r["src"] for r in ad if r["kind"] in ("dcsync", "netlogon-pwset2")} | {s for (s, d), n in au3.items() if n >= 50}
    att = red | c2 | tools | adsrc
    cnt = collections.Counter(); det = collections.Counter()  # det: (category, bin, team, attacker) -> events
    import zones
    def add(cat, ts, team_host=None, attacker=None):
        b = int(ts // BIN) * BIN; cnt[(cat, b)] += 1
        u = zones.unit(team_host) if team_host else None
        det[(cat, b, u if u is not None else -1, attacker or "")] += 1
    for l in gzip.open(os.path.join(D, "v8", E, "events_all.jsonl.gz"), "rt"):
        r = json.loads(l); t, s, d, ts, x = r["type"], r.get("src"), r.get("dst"), r["ts"], r.get("text", "")
        if t == "HTTP" and TOOL.search(x): add("Web attack tools (gobuster/sqlmap/WPScan/Nmap)", ts, d, s)
        if t == "HTTP" and EXPL.search(x): add("Exploit payloads in web requests", ts, d, s)
        if t == "CONN" and s in att: add("Scanning from attacker hosts", ts, d, s)
        if t == "SSH" and s in att: add("SSH logins by attackers" if "auth_success=True" in x else "SSH attempts by attackers", ts, d, s)
        if d in c2 or s in c2:
            if t == "FILE" and "dosexec" in x: add("Executables pushed from C2", ts, d, s)
            elif s not in c2: add("Team hosts calling C2 (beacons)", ts, s, d)
        if t == "NOTICE": add("Zeek attack notices", ts, d, s if s in att else "")
    for r in ad:
        k, ts, u = r["kind"], r["ts"], r.get("user") or ""
        sd = (r["dst"], r["src"])
        if k == "dcsync": add("DCSync (password hash dump)", ts, *sd)
        elif k == "netlogon-auth3" and au3[(r["src"], r["dst"])] >= 50: add("ZeroLogon attempts", ts, *sd)
        elif k == "netlogon-pwset2": add("ZeroLogon DC password reset", ts, *sd)
        elif k == "ntlm" and u.endswith("$") and r["src"] in att: add("Logins as a DC machine account", ts, *sd)
        elif k == "ntlm" and u == "Administrator" and r["src"] in att: add("Administrator logins by attackers", ts, *sd)
        elif k == "winrm" and r["src"] in att: add("Remote PowerShell (WinRM) by attackers", ts, *sd)
        elif k in ("coercion", "remote-exec"): add("Coercion / remote execution", ts, *sd)
    # event window = bins holding DCSync / scanning activity span (drops stray timestamps far outside the day)
    bins = sorted({b for _, b in cnt}); lo, hi = bins[0], bins[-1]
    rows = [{"bin_start": iso(b), "time_utc": iso(b)[11:16], "category": c, "stage": STAGE[c], "events": cnt.get((c, b), 0)}
            for c in STAGE for b in range(lo, hi + BIN, BIN) if any(k[0] == c for k in cnt)]
    code = open(os.path.abspath(__file__)).read()
    meta = [{"label": "inv5_timeline.py", "value": code, "type": "code", "lang": "python"},
            {"label": "Inputs", "value": "events_all.jsonl.gz (inv5 events), ad_timeline tl_*_inv5.jsonl.gz (Zeek dce_rpc/ntlm/http on the three Macs), netmap.json, content_flags.json"},
            {"label": "Attacker hosts", "value": f"{len(att)} (netmap red {len(red)}, C2 {len(c2)}, attack-tool UA {len(tools)}, AD-attack {len(adsrc)})"}]
    out = os.path.join(D, "v8", "inv5_timeline"); os.makedirs(out, exist_ok=True)
    json.dump({"rows": rows, "meta": meta}, open(os.path.join(out, "activity.json"), "w"))
    # detail: one row per (5-minute bin, category, team, attacker) with events; team -1 = not a team host
    role = {**{h: "netmap red" for h in red}, **{h: "C2 server" for h in c2}}
    for h in tools: role.setdefault(h, "attack-tool user agent")
    for h in adsrc: role.setdefault(h, "AD attack (not in netmap)")
    drows = [{"bin_start": iso(b), "category": c, "stage": STAGE[c], "team": u, "attacker": a, "attacker_kind": role.get(a, ""),
              "events": n} for (c, b, u, a), n in det.items() if lo <= b <= hi]
    json.dump({"rows": drows, "meta": meta + [{"label": "Team", "value": "third octet of the team host involved (destination, or the beaconing source); -1 = none"}]},
              open(os.path.join(out, "activity_detail.json"), "w"))
    print(f"detail rows {len(drows)}, teams {len({r['team'] for r in drows})}, attackers {len({r['attacker'] for r in drows})}")
    dc = collections.defaultdict(lambda: {"dcsync": [], "reset": []})
    for r in ad:
        if r["kind"] == "dcsync": dc[r["dst"]]["dcsync"].append(r["ts"])
        if r["kind"] == "netlogon-pwset2": dc[r["dst"]]["reset"].append(r["ts"])
    chain = []
    for d, v in dc.items():
        bursts = []
        for t in sorted(v["dcsync"]):
            if bursts and t - bursts[-1][1] < 600: bursts[-1][1] = t; bursts[-1][2] += 1
            else: bursts.append([t, t, 1])
        for i, (s, _, n) in enumerate(bursts):
            chain.append({"dc": d, "team": int(d.split(".")[2]), "action": "DCSync dump", "at": iso(s), "time_utc": iso(s)[11:16], "calls": n, "round": i + 1})
        for t in sorted({int(t // 60) * 60 for t in v["reset"]}):
            chain.append({"dc": d, "team": int(d.split(".")[2]), "action": "ZeroLogon reset", "at": iso(t), "time_utc": iso(t)[11:16], "calls": sum(1 for x in v["reset"] if int(x // 60) * 60 == t), "round": 0})
    chain.sort(key=lambda r: (r["team"], r["at"]))
    json.dump({"rows": chain, "meta": meta[:2] + [{"label": "Burst", "value": "DCSync calls to one DC with gaps under 10 minutes"}]},
              open(os.path.join(out, "dc_chain.json"), "w"))
    print(f"activity rows {len(rows)} ({len({r['category'] for r in rows})} categories, {iso(lo)}..{iso(hi)}); dc_chain rows {len(chain)}")


if __name__ == "__main__":
    main()
