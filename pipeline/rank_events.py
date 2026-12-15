#!/usr/bin/env python3
"""Merge classify.py bulk output (JSON lines with probs.yes = p(attacker activity)) and rank events for triage.
Usage: rank_events.py shard*.jsonl [--top 40] [--findings 15 [--explain]] > ranked.jsonl   (report on stderr)
  --findings N : group the top-scored events into N findings (same DNS domain / HTTP path / SSH client / ...)
  --explain    : ask the chat model (mlx_lm.server, default localhost:8091-8093 via ./qclass.sh tunnel) to say in
                 1-2 sentences what looks suspicious about each finding, spread across the Macs in parallel"""
import argparse, collections, json, re, statistics, sys, urllib.request
from concurrent.futures import ThreadPoolExecutor

a = argparse.ArgumentParser()
a.add_argument("files", nargs="+")
a.add_argument("--top", type=int, default=40)
a.add_argument("--findings", type=int, default=0)
a.add_argument("--pool", type=int, default=1500, help="how many top-scored events to group into findings")
a.add_argument("--explain", action="store_true")
a.add_argument("--chat", default="http://localhost:8091,http://localhost:8092,http://localhost:8093")
args = a.parse_args()


def signature(text):
    """What makes two events 'the same finding'."""
    t, rest = text.split(" ", 1)
    kv = dict(re.findall(r"(\w+)=(\S+)", rest))
    arrow = rest.split(" ")
    if t == "DNS":
        return t, "domain " + ".".join(kv.get("query", "?").rstrip(".").split(".")[-2:])
    if t == "HTTP":
        # rest = "src -> dst METHOD host/uri k=v ...": group by method + path (host dropped, so one pattern across
        # many targets is one finding)
        method, url = (arrow[3], arrow[4]) if len(arrow) > 4 else ("?", "?")
        path = url if url.startswith("/") else "/" + url.split("/", 1)[1] if "/" in url else url
        return t, "request " + method + " " + re.sub(r"\?.*", "", path)[-60:]
    if t == "SSH":
        return t, "client " + kv.get("client", "?") + " auth_success=" + kv.get("auth_success", "?")
    if t == "NTLM":
        return t, "account " + kv.get("domainname", "?") + "\\" + re.sub(r"\d+$", "*", kv.get("username", "?"))
    if t == "CONN":
        return t, "to port " + arrow[2].split(":")[-1]
    if t == "WEIRD":
        return t, kv.get("name", "?")
    return t, " ".join(f"{k}={v}" for k, v in list(kv.items())[:2])


def explain(example, n, hosts, url):
    q = (f"This network event was flagged as possibly malicious (seen {n} times from {hosts} source hosts). In 1-2 short "
         f"sentences, say which specific fields in the event look suspicious and what kind of activity that pattern "
         f"usually indicates. Only describe what is visible in the event: do not guess tool, malware or group names, and "
         f"do not cite MITRE ATT&CK IDs. If it could plausibly be benign, say so.\nEvent: {example}")
    body = json.dumps({"messages": [{"role": "system", "content": "You are a concise SOC analyst."},
                                    {"role": "user", "content": q}], "max_tokens": 90, "temperature": 0,
                       "chat_template_kwargs": {"enable_thinking": False}}).encode()
    try:
        with urllib.request.urlopen(urllib.request.Request(url + "/v1/chat/completions", body,
                                                           {"Content-Type": "application/json"}), timeout=120) as r:
            return json.load(r)["choices"][0]["message"]["content"].strip().replace("\n", " ")
    except Exception as e:
        return f"(no explanation: {e})"

rows = [json.loads(l) for f in args.files for l in open(f) if l.strip()]
rows.sort(key=lambda r: -r["probs"]["yes"])
for r in rows:
    print(json.dumps(r))

err = sys.stderr
ps = [r["probs"]["yes"] for r in rows]
print(f"{len(rows)} events | p(malicious): median {statistics.median(ps):.2f} | "
      + " | ".join(f">={t}: {sum(p >= t for p in ps)}" for t in (0.5, 0.8, 0.9, 0.95)), file=err)
by = collections.defaultdict(list)
for r in rows:
    by[r["text"].split(" ", 1)[0]].append(r["probs"]["yes"])
print(f"\n{'type':10} {'events':>7} {'mean p':>7} {'>=0.9':>6}", file=err)
for t, v in sorted(by.items(), key=lambda kv: -statistics.mean(kv[1])):
    print(f"{t:10} {len(v):7} {statistics.mean(v):7.2f} {sum(p >= 0.9 for p in v):6}", file=err)
if args.findings:
    groups = collections.defaultdict(list)
    for r in rows[:args.pool]:
        groups[signature(r["text"])].append(r)
    found = sorted(groups.items(), key=lambda kv: -max(r["probs"]["yes"] for r in kv[1]))[:args.findings]
    for (t, key), g in found:  # count every event of that kind, not just the top pool
        allg = [r for r in rows if signature(r["text"]) == (t, key)]
        g.append(len(allg)); g.append(len({r["text"].split()[1].split(":")[0] for r in allg}))
    notes = [""] * len(found)
    if args.explain:
        urls = args.chat.split(",")
        with ThreadPoolExecutor(len(urls) * 2) as ex:
            notes = list(ex.map(lambda i_f: explain(i_f[1][1][0]["text"][:400], i_f[1][1][-2], i_f[1][1][-1],
                                                    urls[i_f[0] % len(urls)]), enumerate(found)))
    print(f"\nfindings (top {args.pool} events grouped):", file=err)
    for k, (((t, key), g), note) in enumerate(zip(found, notes), 1):
        n_all, hosts, ev = g[-2], g[-1], g[:-2]
        print(f"\n#{k} [{t}] {key}\n    max p={max(r['probs']['yes'] for r in ev):.2f} | {n_all} events from {hosts} "
              f"source host(s) | {len(ev)} in the top {args.pool}\n    e.g. {ev[0]['text'][:160]}", file=err)
        if note:
            print(f"    why: {note}", file=err)
else:
    print(f"\ntop {args.top}:", file=err)
    for r in rows[:args.top]:
        print(f"{r['probs']['yes']:.3f}  {r['text'][:170]}", file=err)
