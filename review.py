#!/usr/bin/env python3
"""Incident layer reviewer (V6-PLAN.md C2): Qwen3.8-27B reads each host's timeline (timeline.py) and returns a
structured verdict; every cited evidence id is checked against that host's timeline (hallucination check, C evaluation 1).
  review.py --timelines timelines.json --out incidents.jsonl [--url http://127.0.0.1:11444] [--par 4] [--hosts a,b] [--think]
Default server: the B60 box's vllm-tp2 (Qwen3.8-27B, tensor parallel over both B60s, --max-num-seqs 4).
Resumable (hosts already in --out are skipped). Hosts with an empty timeline are recorded as "no evidence", not sent."""
import argparse, json, os, re, threading, time, urllib.request
from concurrent.futures import ThreadPoolExecutor

SYSTEM = ("You are a senior incident responder reviewing one host's network timeline from a CCDC (collegiate cyber defense) "
          "competition. Blue teams defend {net}. A red team attacks from outside addresses; roles in "
          "parentheses are evidence-based guesses. The scoring engine also connects and logs in to services all day, so a "
          "login or a scan alone is not a compromise. Decide from the evidence only.")
ASK = ('Was this host compromised? "Compromised" means the red team gained code execution or control: e.g. exploitation '
       "with a response showing it worked (command output, leaked system files), a payload or tool delivered and run, "
       "an implant beaconing to a C2 server, or an attacker login followed by attacker activity. Scans and failed or "
       "unconfirmed attacks alone are not a compromise.\n"
       "Answer with only a JSON object, no other text:\n"
       '{"compromised": "yes"|"no"|"unclear", "confidence": 0.0-1.0, "first_evidence_time": "HH:MM" or null, '
       '"initial_access": "...", "c2": "...", "lateral_movement": "...", "persistence": "...", '
       '"evidence_ids": ["E..."], "summary": "at most 60 words"}\n'
       "Cite only evidence ids that appear in the timeline, the ones that support your answer.")
a = argparse.ArgumentParser()
a.add_argument("--timelines", required=True)
a.add_argument("--out", required=True)
a.add_argument("--url", default="http://127.0.0.1:11444")
a.add_argument("--model", default="qwen3.8-27b")
a.add_argument("--par", type=int, default=4, help="parallel requests (match the server's --max-num-seqs)")
a.add_argument("--max-tokens", type=int, default=2048)
a.add_argument("--hosts", help="comma list: review only these (testing)")
a.add_argument("--team-net", default="10.100.0.0/16", help="team networks, team number = 3rd octet (comp.json)")
a.add_argument("--think", action="store_true", help="let the model think first (slower; default is off, which is what "
               "fixed the truncated JSON answers)")
args = a.parse_args()
o = args.team_net.split(".")
SYSTEM = SYSTEM.format(net=f"{o[0]}.{o[1]}.<team>.0/24")  # 10.100.0.0/16 -> the v6 wording, unchanged
T = json.load(open(args.timelines))
done = set()
if os.path.exists(args.out):
    done = {json.loads(l)["host"] for l in open(args.out)}
todo = [h for h in (args.hosts.split(",") if args.hosts else T) if h not in done]
lock = threading.Lock()
fo = open(args.out, "a")


def times_of(v):  # evidence id -> (first HH:MM, last HH:MM) from the timeline lines
    out = {}
    for l in v["lines"]:
        m = re.match(r"(\d\d:\d\d)(?:-(\d\d:\d\d))? .*\[(E\d+)\]$", l)
        if m:
            out[m.group(3)] = (m.group(1), m.group(2) or m.group(1))
    return out


def review(h):
    v = T[h]
    rec = {"host": h, "team": v["team"], "lines": len(v["lines"])}
    if not v["lines"]:
        rec.update(compromised="no", confidence=None, reviewed=False, summary="no key moments in the timeline")
    else:
        text = "\n".join(v["header"]) + "\n\nTimeline (UTC, first-last time, count, evidence id):\n" + "\n".join(v["lines"])
        body = {"model": args.model, "temperature": 0, "max_tokens": args.max_tokens,
                "messages": [{"role": "system", "content": SYSTEM}, {"role": "user", "content": text + "\n\n" + ASK}]}
        if not args.think:
            body["chat_template_kwargs"] = {"enable_thinking": False}
        t0 = time.time()
        for attempt in range(20):
            try:
                d = json.load(urllib.request.urlopen(urllib.request.Request(
                    args.url + "/v1/chat/completions", json.dumps(body).encode(), {"Content-Type": "application/json"}), timeout=1800))
                break
            except Exception as e:
                print(f"!! {h}: {e} (retry {attempt + 1})", flush=True); time.sleep(30)
        else:
            return
        msg = d["choices"][0]["message"]; content = msg.get("content") or ""
        m = re.search(r"\{.*\}", content, re.S)
        try:
            ans = json.loads(m.group(0)) if m else {}
        except json.JSONDecodeError:
            ans = {}
        tm = times_of(v)
        cited = [e for e in ans.get("evidence_ids", []) if isinstance(e, str)]
        valid = [e for e in cited if e in tm]
        rec.update(ans, reviewed=True, seconds=round(time.time() - t0), finish=d["choices"][0].get("finish_reason"),
                   usage=d.get("usage"), parse_ok=bool(ans), cited=len(cited), cited_valid=len(valid),
                   invalid_ids=[e for e in cited if e not in tm])
        if not ans:  # keep what the model said so a failed parse can be read (e.g. prose instead of JSON)
            rec["raw"] = content[:4000]
        fet = ans.get("first_evidence_time")
        if fet and valid:  # C evaluation 1: the claimed first time must fall within the cited evidence's time span
            span = sorted(x for e in valid for x in tm[e])
            rec["time_consistent"] = span[0] <= fet <= span[-1] or any(tm[e][0] == fet for e in valid)
    with lock:
        fo.write(json.dumps(rec) + "\n"); fo.flush()
        print(f"{h} team {v['team']}: {rec.get('compromised')} ({rec.get('confidence')}) {rec.get('seconds', 0)}s "
              f"cited {rec.get('cited', 0)} valid {rec.get('cited_valid', 0)} | {str(rec.get('summary'))[:110]}", flush=True)


print(f"{len(todo)} hosts to review ({len(done)} already in {args.out})", flush=True)
with ThreadPoolExecutor(args.par) as ex:
    list(ex.map(review, todo))
