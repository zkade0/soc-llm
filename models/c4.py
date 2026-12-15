#!/usr/bin/env python3
"""V6-PLAN.md C4: second opinion from Qwen3.8-27B on the 4B's borderline signatures (0.3 <= p < 0.9), the N with the
most events, same few-shot D prompt (via qclassd_gguf.py pointed at the 27B's llama-server). Reported as agreement;
never overwrites the 4B score.
  c4.py --dataset ~/wrccdc/invitationals5/dataset-v6 --url http://127.0.0.1:8098 --out c4.jsonl [-n 2000]"""
import argparse, csv, json, os, urllib.request

a = argparse.ArgumentParser()
a.add_argument("--dataset", required=True)
a.add_argument("--url", default="http://127.0.0.1:8098")
a.add_argument("--out", required=True)
a.add_argument("-n", type=int, default=2000)
a.add_argument("--fewshot", default=os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "fewshot-inv5.json"))
a.add_argument("--question", default="Is this network event likely malicious or attacker activity (for example scanning, "
               "brute force, exploitation, command-and-control, lateral movement, or data exfiltration)?")
args = a.parse_args()
rows = [r for r in csv.DictReader(open(os.path.join(args.dataset, "signatures.csv")))
        if r["p_malicious"] and 0.3 <= float(r["p_malicious"]) < 0.9]
rows = sorted(rows, key=lambda r: -int(r["events"]))[:args.n]
done = {json.loads(l)["sig"] for l in open(args.out)} if os.path.exists(args.out) else set()
shots = [[e["text"], "yes" if e["attack"] else "no"] for e in json.load(open(args.fewshot))]
fo = open(args.out, "a")
todo = [r for r in rows if r["signature"] not in done]
print(f"{len(rows)} borderline signatures selected, {len(todo)} to score", flush=True)
for i in range(0, len(todo), 8):
    b = todo[i:i + 8]
    body = json.dumps({"question": args.question, "options": None, "menu": "D", "examples": shots,
                       "texts": [r["example"] for r in b]}).encode()
    res = json.load(urllib.request.urlopen(urllib.request.Request(args.url + "/classify", body,
                                           {"Content-Type": "application/json"}), timeout=1800))["results"]
    for r, x in zip(b, res):
        fo.write(json.dumps({"sig": r["signature"], "type": r["type"], "events": int(r["events"]), "p4": float(r["p_malicious"]),
                             "p27": x["probs"]["yes"] if x["probs"] else None, "cov": x["coverage"]}) + "\n")
    fo.flush()
    if i % 200 == 0:
        print(f"{i + len(b)}/{len(todo)}", flush=True)
L = [json.loads(l) for l in open(args.out)]
S = [x for x in L if x["p27"] is not None]
agree = sum((x["p4"] >= .5) == (x["p27"] >= .5) for x in S)
print(f"C4: {len(L)} scored by the 27B ({len(L) - len(S)} unscored); same side of 0.5 as the 4B: {agree}/{len(S)} = "
      f"{agree / max(1, len(S)):.1%}; 27B >= 0.5: {sum(x['p27'] >= .5 for x in S)}")
