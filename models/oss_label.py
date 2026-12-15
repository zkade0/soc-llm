#!/usr/bin/env python3
"""Pre-fill labels.csv (from label.py sample) with gpt-oss-20b: each row gets the event plus a digest of everything its
source host did that day, and gpt-oss reasons, then answers {label, role, reason}. Only empty label cells are filled;
notes are prefixed "gpt-oss:" so model labels stay distinguishable from yours. Resumable (DATASET/labels-oss.jsonl).
  ./oss.sh start; ssh -f -N -L 18080:127.0.0.1:8080 kaden@mac1.local
  oss_label.py datasets/invitationals5 [--url http://127.0.0.1:18080]"""
import argparse, collections, csv, gzip, json, os, re, threading, urllib.request
from concurrent.futures import ThreadPoolExecutor

a = argparse.ArgumentParser()
a.add_argument("dataset")
a.add_argument("--url", default="http://127.0.0.1:18080")
a.add_argument("--workers", type=int, default=3)
args = a.parse_args()
lp, op = os.path.join(args.dataset, "labels.csv"), os.path.join(args.dataset, "labels-oss.jsonl")
rows = list(csv.DictReader(open(lp)))
src_of = lambda text: re.match(r"\S+ (\S+?)(?::\d+)? ", text)[1]

# ---- per-source digest of the whole day (one pass over events.jsonl.gz) ----
want = {src_of(r["example"]) for r in rows}
D = {h: {"n": 0, "types": collections.Counter(), "dst": set(), "teams": set(), "ua": collections.Counter(),
         "ports": collections.Counter(), "first": None, "last": None, "ex": {}} for h in want}
for l in gzip.open(os.path.join(args.dataset, "events.jsonl.gz"), "rt"):
    r = json.loads(l)
    d = D.get(r["src"])
    if not d:
        continue
    d["n"] += 1; d["types"][r["type"]] += 1; d["dst"].add(r["dst"])
    if m := re.match(r"10\.100\.(\d+)\.", r["dst"] or ""): d["teams"].add(m[1])
    if m := re.search(r"user_agent=(.{1,50})", r["text"]): d["ua"][m[1].split(" request_body")[0]] += 1
    if m := re.search(r"top ports (\S+)", r["text"]): d["ports"].update(m[1].rstrip(";").split(","))
    d["first"] = d["first"] or r["time"][11:19]; d["last"] = r["time"][11:19]
    d["ex"].setdefault(r["type"], r["text"][:200])


def digest(h):
    d = D[h]
    return (f"Source {h} over the whole day ({d['first']}-{d['last']} UTC): {d['n']} events, "
            f"types {dict(d['types'].most_common(6))}, {len(d['dst'])} distinct destinations across {len(d['teams'])} "
            f"team networks (10.100.1XX.0/24). Top ports {[p for p, _ in d['ports'].most_common(8)]}. "
            f"User-agents {[u for u, _ in d['ua'].most_common(5)]}. One example per type:\n"
            + "\n".join(f"  {e}" for e in d["ex"].values()))


SYSTEM = ("<|start|>system<|message|>You are ChatGPT, a large language model trained by OpenAI.\nKnowledge cutoff: "
          "2024-06\n\nReasoning: low\n\n# Valid channels: analysis, commentary, final. Channel must be included for "
          "every message.<|end|>")
DEV = ("<|start|>developer<|message|># Instructions\n\nYou are labelling network events from a WRCCDC (collegiate cyber "
       "defense) competition capture, to build ground truth for a classifier. Blue teams defend networks "
       "10.100.1XX.0/24 (one per team). Outside hosts include the RED TEAM (attackers: scanning, directory busting, "
       "brute force, exploitation, logging in to team boxes with stolen or default credentials, persistence) and the "
       "SCORING ENGINE (regularly checks every team's services the same way each round: web pages, logins over SSH/"
       "FTP/SMTP, DNS lookups; benign). Team hosts' own traffic (updates, DNS, browsing, admin work) is benign unless it "
       "shows compromise (beaconing, attacker tools, exfiltration). Judge the event using the source's whole-day "
       "behaviour. Label 1 = red-team/malicious activity, 0 = benign (scoring engine, team, normal internet), null = "
       "genuinely can't tell.\nReply in the final channel with only JSON: "
       '{"label": 1|0|null, "role": "red team|scoring engine|blue team|internet|unknown", "reason": "<= 25 words"}<|end|>')


def ask(row):
    h = src_of(row["example"])
    user = f"Event ({row['type']}, {row['events']} events share this signature):\n{row['example']}\n\n{digest(h)}"
    body = {"prompt": SYSTEM + DEV + f"<|start|>user<|message|>{user}<|end|><|start|>assistant", "max_tokens": 2500,
            "temperature": 0}
    req = urllib.request.Request(args.url + "/v1/completions", json.dumps(body).encode(), {"Content-Type": "application/json"})
    text = json.load(urllib.request.urlopen(req, timeout=900))["choices"][0]["text"]
    if "final<|message|>" not in text:  # ran out of tokens while still reasoning
        return {"label": None, "role": "unknown", "reason": "no final answer (reasoning too long)"}
    m = re.findall(r"\{.*?\}", text.split("final<|message|>")[-1], re.S)
    try:
        return json.loads(m[-1]) if m else {"label": None, "role": "unknown", "reason": "no JSON: " + text[-80:]}
    except json.JSONDecodeError:
        return {"label": None, "role": "unknown", "reason": "bad JSON: " + m[-1][:80]}


done = {json.loads(l)["signature"] for l in open(op)} if os.path.exists(op) else set()
todo = [r for r in rows if r["signature"] not in done and not r["label"].strip()]
lock, n = threading.Lock(), [0]
out = open(op, "a")


def work(row):
    v = ask(row)
    with lock:
        out.write(json.dumps({"signature": row["signature"], **v}) + "\n"); out.flush(); n[0] += 1
        print(f"[{n[0]}/{len(todo)}] {v.get('label')} {v.get('role')}: {row['example'][:70]} | {v.get('reason')}", flush=True)


print(f"{len(todo)} rows to label ({len(done)} already in {op})", flush=True)
with ThreadPoolExecutor(args.workers) as ex:
    list(ex.map(work, todo))

# ---- merge into labels.csv: fill empty labels only ----
V = {}
for l in open(op):
    v = json.loads(l); V[v["signature"]] = v
for r in rows:
    v = V.get(r["signature"])
    if v and not r["label"].strip():
        r["label"] = "" if v.get("label") is None else str(v["label"])
        r["note"] = f"gpt-oss: {v.get('role')}: {v.get('reason')}" + (f" | {r['note']}" if r["note"] else "")
with open(lp, "w", newline="") as f:
    w = csv.DictWriter(f, rows[0].keys()); w.writeheader(); w.writerows(rows)
c = collections.Counter(str(v.get("label")) for v in V.values())
print(f"labels.csv updated: {c['1']} malicious, {c['0']} benign, {c['None']} unsure (left blank)")
