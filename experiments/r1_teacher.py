#!/usr/bin/env python3
"""R1 teacher labels (V8-PLAN.md R1): the cloud model judges each host's behavioural profile. Same system prompt,
summary and model as profile_triage.py --score, with two fixes found on the first run (2026-11-04: 137 of 316 quals
verdicts were exactly 0.5 = profile_triage.py's "no SCORE line found" fallback, indistinguishable from a real 0.5):
  - output budget 4000 tokens (profile_triage.py: 1200 -- a reasoning model can spend it all before answering),
    one retry at 8000 if the reply still has no SCORE line
  - an unanswerable profile is recorded as p = null with the reply's finish_reason, never as 0.5
Verdicts that DID parse in profile_triage.py's cache (p != 0.5) are reused, not re-asked.
Cloud calls are gated for Claude Code: Kaden runs this via `!`. Writes only datasets/v8/<event>/teacher_r1.jsonl.
The API key is read from the main folder's .env (--env), never printed.

  ./r1_teacher.py --base ~/Documents/School/School/research/mac-cluster/datasets [--events quals ...]
  ./r1_teacher.py --base ... --plants 5   # the teacher on R4 planted attacks: 5 per (attack, placement) per event,
                                          # seeded -> datasets/v8/<event>/teacher_plants.jsonl (is the teacher right?)
  ./r1_teacher.py --base ... --sample a2_todo.jsonl --out teacher_a2.jsonl   # any host list (A2: triage.py --queue)"""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import argparse, concurrent.futures, json, os, re, sys, threading, urllib.request, uuid
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

EVENTS = ["quals", "invitationals2", "invitationals3", "invitationals4", "invitationals5", "invitationals6"]
OLD = "teacher_sample_verdict_deepseek-v4-1-flash.jsonl"


def load_env(path):
    if os.path.exists(path):
        for ln in open(path):
            ln = ln.strip()
            if ln and not ln.startswith("#") and "=" in ln:
                k, _, v = ln.partition("=")
                os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True); ap.add_argument("--events", nargs="+", default=EVENTS)
    ap.add_argument("--env", default=os.path.join(os.path.dirname(HERE), "mac-cluster", ".env"))
    ap.add_argument("--workers", type=int, default=8); ap.add_argument("--timeout", type=int, default=240)
    ap.add_argument("--plants", type=int, default=0, help="label N planted attacks per (attack, placement) instead")
    ap.add_argument("--tag", default="", help="plant set suffix: reads plant_results<tag>.json, writes teacher_plants<tag>.jsonl")
    ap.add_argument("--sample", default="teacher_sample.jsonl", help="host profiles to judge (in datasets/v8/<event>/)")
    ap.add_argument("--out", default="teacher_r1.jsonl", help="verdict file (in datasets/v8/<event>/)")
    a = ap.parse_args()
    load_env(a.env)
    import cloud_adjudicate as ca
    import profile_triage as pt
    URL, KEY_ID, MODEL = ca.PROVIDERS["opencode-go"]; k = ca.key(KEY_ID)

    def ask(text):
        for budget in (4000, 8000):
            body = {"model": MODEL, "temperature": 0, "max_tokens": budget,
                    "messages": [{"role": "system", "content": pt.SYSTEM}, {"role": "user", "content": text}]}
            req = urllib.request.Request(URL, data=json.dumps(body).encode(), headers={
                "Authorization": f"Bearer {k}", "Content-Type": "application/json", "User-Agent": ca.UA,
                "x-opencode-session": "sess_" + uuid.uuid4().hex})
            r = json.load(urllib.request.urlopen(req, timeout=a.timeout))
            ch = r["choices"][0]; msg = ch["message"].get("content") or ""
            m = re.findall(r"SCORE:\s*([01](?:\.\d+)?)", msg)
            if m:
                return {"p": max(0.0, min(1.0, float(m[-1]))), "finish": ch.get("finish_reason"), "budget": budget,
                        "why": msg.rsplit("SCORE:", 1)[0].strip()[-400:]}
        return {"p": None, "finish": ch.get("finish_reason"), "budget": budget, "why": msg[-200:]}

    lock = threading.Lock()
    for e in a.events:
        d = os.path.join(a.base, "v8", e)
        if a.plants:  # planted attacks: hidden ones keep their host's real content, fresh ones have none
            import random
            pl = json.load(open(os.path.join(d, f"plant_results{a.tag}.json")))["plants"]
            cells = {}
            for i, x in enumerate(pl):
                cells.setdefault((x["kind"], x["place"]), []).append(i)
            pick = sorted(i for c, ix in sorted(cells.items()) for i in random.Random(f"r1p{a.tag}/{e}/{c}").sample(ix, min(a.plants, len(ix))))
            profs = [dict(pl[i]["profile"], src=pl[i]["src"], behavior=pl[i]["behavior"], plant=i,
                          kind=pl[i]["kind"], place=pl[i]["place"]) for i in pick]
            out = os.path.join(d, f"teacher_plants{a.tag}.jsonl")
        else:
            profs = [json.loads(l) for l in open(os.path.join(d, a.sample))]
            out = os.path.join(d, a.out)
        cont = pt.content(os.path.join(d, "events_all.jsonl.gz"))
        key_of = (lambda p: p["plant"]) if a.plants else (lambda p: p["src"])
        done = {json.loads(l)["plant" if a.plants else "src"] for l in open(out)} if os.path.exists(out) else set()
        reuse = {}
        if os.path.exists(os.path.join(d, OLD)) and not a.plants:
            for l in open(os.path.join(d, OLD)):
                x = json.loads(l)
                if x["p"] != 0.5:  # parsed in the first run; 0.5 there may be the no-answer fallback
                    reuse[x["src"]] = x["p"]
        with open(out, "a") as f:
            for p in profs:
                if p["src"] in reuse and p["src"] not in done:
                    f.write(json.dumps({"src": p["src"], "p": reuse[p["src"]], "behavior": p["behavior"],
                                        "from": "profile_triage first run"}) + "\n")
                    done.add(p["src"])
        todo = [p for p in profs if key_of(p) not in done]
        print(f"{e}: {len(profs)} profiles, {len(done)} already labelled, {len(todo)} to ask", flush=True)

        def work(p):
            try:
                v = ask(pt.summary(p, cont.get(p["src"])))
            except Exception as ex:  # network / gateway error: leave it unlabelled so a rerun retries it
                return p["src"], f"error {type(ex).__name__}"
            with lock, open(out, "a") as f:
                f.write(json.dumps({"src": p["src"], "behavior": p["behavior"], **v,
                                    **({k: p[k] for k in ("plant", "kind", "place")} if a.plants else {})}) + "\n")
            return p["src"], v["p"]
        with concurrent.futures.ThreadPoolExecutor(max_workers=a.workers) as ex:
            res = list(ex.map(work, todo))
        errs = sum(isinstance(v, str) for _, v in res); none = sum(v is None for _, v in res)
        print(f"  {e}: asked {len(todo)}; no answer {none}; errors {errs} (rerun to retry errors)", flush=True)


if __name__ == "__main__":
    sys.exit(main())
