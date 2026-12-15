#!/usr/bin/env python3
"""A2 (V8-PLAN.md, docs/A2-PREREG.md): behaviour-first triage. The unit is the HOST (flow_profile over the day), not
the signature; the per-signature 4B pass becomes one cheap, local pre-filter among others. Stdlib only.

Queue (local, no calls) -- a host is sent to the cloud if any cheap signal fires:
  rules    flow_profile behaviour is an alarm (scan?, flood/DoS?, exfil?, beacon/C2?)
  iforest  r3.py isolation-forest score in the event's top 5 %
  4b       the host's highest 4B verdict over its own signatures is in the event's top 5 % (ranked per event: an
           absolute cut does not transfer -- calibrated >= 0.9 fires on 56-68 % of hosts outside inv5)
  tool     an attack-tool user agent (netmap.py's list, as r5.py; NOT profile_triage's list, which R2 found inverted)
Cloud: r1_teacher.py's per-host analyst (profile + content highlights, same prompt); hosts it already judged in R1
(teacher_r1.jsonl) are reused, the rest are asked once (teacher_a2.jsonl).

  ./triage.py --queue datasets/invitationals5      # -> datasets/v8/<e>/a2_queue.jsonl + a2_todo.jsonl (hosts to ask)
  ./r1_teacher.py --base datasets --events invitationals5 --sample a2_todo.jsonl --out teacher_a2.jsonl --env .env
  ./triage.py --eval [--events ...] [--out docs/A2-RESULTS.txt]   # coverage of known actors, calls and cost"""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import argparse, collections, csv, gzip, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from r3 import ALARM, EVENTS, IForest, vec
from r5 import TOOLS, verdicts

csv.field_size_limit(10 ** 8)
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COST_PER_CALL = 0.00021  # metered DeepSeek-Flash $/call (docs/COST.md)
TOP = 0.05


def host_content(base, e):
    """src -> (highest 4B p over its signatures, attack-tool UA seen) from events_all + the event's 4B verdicts."""
    d = os.path.join(base, e)
    v = verdicts(d)
    if not v:  # inv5 keeps its verdicts in signatures.csv
        v = {r["signature"]: float(r["p_malicious"]) for r in csv.DictReader(open(os.path.join(d, "signatures.csv")))
             if r["p_malicious"]}
    mx, tool = collections.defaultdict(float), set()
    for l in gzip.open(os.path.join(base, "v8", e, "events_all.jsonl.gz"), "rt"):
        r = json.loads(l); s = r.get("src")
        if not s:
            continue
        p = v.get(r["sig"])
        if p is not None and p > mx[s]:
            mx[s] = p
        if r["type"] == "HTTP" and TOOLS.search(r.get("text", "")):
            tool.add(s)
    return mx, tool


def build_queue(base, e):
    v8 = os.path.join(base, "v8", e)
    bg = [json.loads(l) for l in open(os.path.join(v8, "bg_profiles.jsonl"))]
    f = IForest([vec(p) for p in bg]); sc = {p["src"]: f(vec(p)) for p in bg}
    s_if = sorted(sc.values()); hi_if = s_if[int((1 - TOP) * len(s_if))]
    mx, tool = host_content(base, e)
    s_4b = sorted(mx.get(p["src"], 0.0) for p in bg); hi_4b = s_4b[int((1 - TOP) * len(s_4b))]
    queue = []
    for p in bg:
        s = p["src"]
        fired = [k for k, x in (("rules", p["behavior"] in ALARM), ("iforest", sc[s] >= hi_if),
                                ("4b", mx.get(s, 0.0) >= hi_4b and mx.get(s, 0.0) > 0), ("tool", s in tool)) if x]
        if fired:
            queue.append(dict(p, fired=fired, p4b_max=round(mx.get(s, 0.0), 4)))
    return bg, queue


def cloud_verdicts(v8):
    out = {}
    for name in ("teacher_r1.jsonl", "teacher_a2.jsonl"):
        p = os.path.join(v8, name)
        if os.path.exists(p):
            for l in open(p):
                x = json.loads(l)
                if x.get("p") is not None:
                    out[x["src"]] = x["p"]
    return out


def queue_cmd(d):
    e = os.path.basename(d.rstrip("/")); base = os.path.dirname(d.rstrip("/"))
    v8 = os.path.join(base, "v8", e)
    bg, q = build_queue(base, e)
    have = cloud_verdicts(v8)
    todo = [x for x in q if x["src"] not in have]
    with open(os.path.join(v8, "a2_queue.jsonl"), "w") as f:
        f.writelines(json.dumps(x) + "\n" for x in q)
    with open(os.path.join(v8, "a2_todo.jsonl"), "w") as f:
        f.writelines(json.dumps({k: v for k, v in x.items() if k not in ("fired", "p4b_max")}) + "\n" for x in todo)
    fired = collections.Counter(k for x in q for k in x["fired"])
    print(f"{e}: {len(bg):,} hosts -> queue {len(q):,} ({len(q) / len(bg):.1%}); fired {dict(fired)}; "
          f"{len(q) - len(todo)} already judged by the cloud, {len(todo)} to ask -> {v8}/a2_todo.jsonl")


def evaluate(base, events, out=None):
    lines = []
    say = lambda s="": (print(s), lines.append(s))
    say("== A2 behaviour-first triage: known actors (netmap red sources) through queue -> cloud; calls vs per-signature ==")
    say(f"   caught = in the queue AND cloud p >= 0.5; metered ${COST_PER_CALL}/call\n")
    for e in events:
        v8 = os.path.join(base, "v8", e)
        if not os.path.exists(os.path.join(v8, "a2_queue.jsonl")):
            say(f"  {e}: no a2_queue.jsonl (run --queue)"); continue
        q = {json.loads(l)["src"]: json.loads(l) for l in open(os.path.join(v8, "a2_queue.jsonl"))}
        bg = {json.loads(l)["src"] for l in open(os.path.join(v8, "bg_profiles.jsonl"))}
        cl = cloud_verdicts(v8)
        nm = json.load(open(os.path.join(base, e, "netmap.json")))
        red = sorted(n[0] for n in nm["nodes"] if n[1] == "red")
        n_sig = sum(1 for _ in open(os.path.join(base, e, "signatures.csv"))) - 1
        judged = sum(s in cl for s in q)
        in_q = [r for r in red if r in q]; caught = [r for r in in_q if (cl.get(r) or 0) >= 0.5]
        unj = [r for r in in_q if r not in cl]
        flagged = sum((cl.get(s) or 0) >= 0.5 for s in q)
        say(f"  {e:<16} hosts {len(bg):>5}  queue {len(q):>4} ({len(q) / len(bg):.1%}), cloud-judged {judged}/{len(q)}, "
            f"flagged {flagged}")
        say(f"  {'':<16} red sources {len(red)}: in queue {len(in_q)}, caught {len(caught)}"
            + (f", not yet judged {len(unj)}" if unj else "")
            + (f" | missed: {', '.join(r for r in in_q if r in cl and r not in caught)}" if len(caught) < len(in_q) - len(unj) else "")
            + (f" | not queued: {', '.join(r for r in red if r not in q)[:120]}" if len(in_q) < len(red) else ""))
        say(f"  {'':<16} calls: behaviour-first {len(q):,} (${len(q) * COST_PER_CALL:.2f}) vs per-signature cloud on "
            f"everything {n_sig:,} (${n_sig * COST_PER_CALL:.2f}); A4 cascade at 5 % ~{round(.054 * n_sig):,}, at 30 % "
            f"~{round(.312 * n_sig):,}")
        rk = sorted(q, key=lambda s: -(cl.get(s) if cl.get(s) is not None else -1))
        with open(os.path.join(v8, "a2_ranked.csv"), "w", newline="") as f:
            w = csv.writer(f); w.writerow(["rank", "src", "cloud_p", "behavior", "fired", "p4b_max", "netmap_role"])
            role = {n[0]: n[1] for n in nm["nodes"]}
            for i, s in enumerate(rk, 1):
                w.writerow([i, s, cl.get(s, ""), q[s]["behavior"], "+".join(q[s]["fired"]), q[s]["p4b_max"], role.get(s, "")])
    if out:
        open(out, "w").write("\n".join(lines) + "\n"); print(f"\nwrote {out}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--queue"); ap.add_argument("--eval", action="store_true")
    ap.add_argument("--base", default=os.path.join(HERE, "datasets")); ap.add_argument("--events", nargs="+", default=EVENTS)
    ap.add_argument("--out")
    a = ap.parse_args()
    if a.queue:
        return queue_cmd(a.queue)
    if a.eval:
        return evaluate(a.base, a.events, a.out)
    ap.print_help()


if __name__ == "__main__":
    sys.exit(main())
