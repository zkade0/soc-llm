#!/usr/bin/env python3
"""The hybrid: content-attach + LLM-over-profiles. Takes flow_profile.py's behavioural profiles (from conn.log)
and attaches each source's CONTENT highlights from events.jsonl.gz -- attack-tool user-agents, Zeek NOTICE /
Suricata ALERTs, tunnel-like DNS -- then builds one rich per-entity summary and (optionally, --score) sends it to
the cloud model to triage. A few hundred rich UEBA-style units instead of ~70k one-off events; cheap at scale
(docs/COST.md). See [[soc-llm-refine-detection]].

The --score call is gated by Claude Code's bot-check classifier, so run that yourself via `!` (key from .env).

  ./profile_triage.py scratch/inv5_profiles.jsonl --events datasets/invitationals5/events.jsonl.gz
  ./profile_triage.py scratch/inv5_profiles.jsonl --events ... --only-interesting --score
"""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import json, gzip, os, sys, re, argparse, collections, concurrent.futures, threading, urllib.request, uuid
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import cloud_adjudicate as ca

ATTACK = re.compile(r'user_agent=(gobuster|sqlmap|wpscan|nmap|nikto|hydra|masscan|dirb|feroxbuster|curl|python-requests)', re.I)
SYSTEM = ("You are a senior SOC analyst in the WRCCDC competition (25 blue teams on 10.100.101-125.x; an external "
          "scoring engine checks everyone's service ports repeatedly; a red team runs real attacks). You are given a "
          "per-source BEHAVIOURAL PROFILE over the whole ~8h window plus its content highlights. Decide if the source "
          "is RED-TEAM MALICIOUS (scan/exploit/C2/exfil/lateral movement), the benign SCORING ENGINE, or NORMAL "
          "service traffic. Reason briefly, then end with exactly one line: 'SCORE: <p>' (0.00 benign .. 1.00 malicious).")


def content(events_path):
    per = collections.defaultdict(lambda: {"ua": set(), "alerts": 0, "notes": collections.Counter(), "dns": collections.Counter()})
    for l in gzip.open(events_path, "rt"):
        e = json.loads(l); s = e.get("src")
        if not s:
            continue
        c = per[s]; t = e.get("type"); txt = e.get("text", "")
        m = ATTACK.search(txt)
        if m:
            c["ua"].add(m.group(1).lower())
        if t in ("NOTICE", "ALERT"):
            c["alerts"] += 1
            nm = re.search(r'(?:note|category)=([^\s;]+)', txt)
            if nm:
                c["notes"][nm.group(1)] += 1
        if t == "DNS":
            qm = re.search(r'query=([^\s]+)', txt)
            if qm:
                q = qm.group(1)
                if len(q) > 40 or len(q.split(".")) > 5 or sum(ch.isdigit() for ch in q) / max(1, len(q)) > 0.3:
                    c["dns"][q[:50]] += 1
    return per


def summary(p, c):
    bits = [f"Source {p['src']}: {p['flows']} flows to {p['dsts']} hosts across {p['teams']} teams on {p['ports']} ports; "
            f"{p['est_frac']} established / {p['fail_frac']} failed; egress {p['egress_MB']}MB, out/in ratio {p['out_in_ratio']}; "
            f"{p['beacon_series']} periodic beacon series; median flow {p['med_dur_s']}s."]
    if c:
        if c["ua"]:
            bits.append(f"attack-tool user-agents seen: {sorted(c['ua'])}")
        if c["alerts"]:
            bits.append(f"{c['alerts']} alerts/notices ({', '.join(f'{k}×{v}' for k, v in c['notes'].most_common(4))})")
        if c["dns"]:
            bits.append(f"tunnel-like DNS queries: {[k for k, _ in c['dns'].most_common(5)]}")
    return " | ".join(bits)


def ask(text, k, url, model, timeout):
    body = {"model": model, "temperature": 0, "max_tokens": 1200,
            "messages": [{"role": "system", "content": SYSTEM}, {"role": "user", "content": text}]}
    req = urllib.request.Request(url, data=json.dumps(body).encode(),
        headers={"Authorization": f"Bearer {k}", "Content-Type": "application/json",
                 "User-Agent": ca.UA, "x-opencode-session": "sess_" + uuid.uuid4().hex})
    r = json.load(urllib.request.urlopen(req, timeout=timeout))
    msg = r["choices"][0]["message"]["content"] or ""
    m = re.findall(r"SCORE:\s*([01](?:\.\d+)?)", msg)
    return float(m[-1]) if m else 0.5


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("profiles"); ap.add_argument("--events", required=True)
    ap.add_argument("--score", action="store_true"); ap.add_argument("--only-interesting", action="store_true")
    ap.add_argument("--provider", default="opencode-go"); ap.add_argument("--model")
    ap.add_argument("--workers", type=int, default=8); ap.add_argument("--timeout", type=int, default=120)
    a = ap.parse_args()
    profs = [json.loads(l) for l in open(a.profiles)]
    cont = content(os.path.expanduser(a.events))
    for p in profs:
        p["summary"] = summary(p, cont.get(p["src"]))
    sel = [p for p in profs if not a.only_interesting or p["behavior"] not in ("normal", "scoring-engine?")]
    out = a.profiles.replace(".jsonl", "_enriched.jsonl")
    with open(out, "w") as fo:
        for p in profs:
            fo.write(json.dumps(p) + "\n")
    print(f"{len(profs)} profiles enriched with content -> {out}  ({len(sel)} interesting)")
    print("\nsample enriched summaries:")
    for p in sorted(sel, key=lambda p: -p["flows"])[:8]:
        print(f"  [{p['behavior']}] {p['summary'][:210]}")
    if a.score:
        URL, KEY_ID, DEF = ca.PROVIDERS[a.provider]; MODEL = a.model or DEF; k = ca.key(KEY_ID); lock = threading.Lock()
        cache_path = a.profiles.replace(".jsonl", "_verdict_" + MODEL.replace("/", "-").replace(".", "-") + ".jsonl")
        cache = {}
        if os.path.exists(cache_path):
            for l in open(cache_path):
                d = json.loads(l); cache[d["src"]] = d["p"]
        todo = [p for p in sel if p["src"] not in cache]
        print(f"\nLLM-triaging {len(todo)} entities with {MODEL} (run via ! -- cloud gated) ...")

        def work(p):
            pv = ask(p["summary"], k, URL, MODEL, a.timeout)
            with lock:
                with open(cache_path, "a") as f:
                    f.write(json.dumps({"src": p["src"], "p": pv, "behavior": p["behavior"]}) + "\n")
            return p["src"], pv
        with concurrent.futures.ThreadPoolExecutor(max_workers=a.workers) as ex:
            for i, (s, pv) in enumerate(ex.map(work, todo), 1):
                if i % 20 == 0:
                    print(f"  {i}/{len(todo)}", flush=True)
        print(f"wrote {cache_path}")


if __name__ == "__main__":
    sys.exit(main())
