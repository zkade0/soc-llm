#!/usr/bin/env python3
"""Reconstruct how many tokens a Mac's classifier (qclassd, Qwen3.5-4B) has processed, using the model's own
tokenizer. qclassd reads the shared prefix (system + question) once per question, then per text only
`text + suffix` (chat-template tail), so tokens = prefix once + sum(len(encode(text + suffix))).
  count_tokens.py shards FILE...          texts classified one per line (the 1 GB WRCCDC bulk run)
  count_tokens.py follow DIR              a day run's follow_classify.py on this Mac: replays which signatures it
                                          classified and with which example text (longest in the first file seen)
Run with the mlx-lm venv python on the Mac that did the work."""
import glob, gzip, json, os, socket, sys
from transformers import AutoTokenizer

Q = ("Is this network event likely malicious or attacker activity (for example scanning, brute force, exploitation, "
     "command-and-control, lateral movement, or data exfiltration)?")
tok = AutoTokenizer.from_pretrained("mlx-community/Qwen3.5-4B-4bit")
msgs = [{"role": "system", "content": "You are a classifier. Answer with exactly one option token and nothing else."},
        {"role": "user", "content": f"Question: {Q}\nReply 1 for yes or 0 for no.\n\nText:\n<<<TEXT>>>"}]
pre, post = tok.apply_chat_template(msgs, add_generation_prompt=True, enable_thinking=False, tokenize=False).split("<<<TEXT>>>")
PREFIX = len(tok.encode(pre, add_special_tokens=False))
n_tok = lambda t: len(tok.encode(t + post, add_special_tokens=False))

mode, rest = sys.argv[1], sys.argv[2:]
texts = []
if mode == "shards":
    for f in rest:
        texts += [l.rstrip("\n")[:600] for l in open(os.path.expanduser(f)) if l.strip()]
elif mode == "follow":
    d = os.path.expanduser(rest[0])
    mine = {json.loads(l)["sig"] for l in open(os.path.join(d, f"verdicts-{socket.gethostname()}.jsonl"))}
    seen = set()
    for f in sorted(glob.glob(os.path.join(d, "events", "*.jsonl.gz"))):
        ex = {}
        for line in gzip.open(f, "rt"):
            r = json.loads(line)
            if r["sig"] in mine and r["sig"] not in seen and len(r["text"]) > len(ex.get(r["sig"], "")):
                ex[r["sig"]] = r["text"]
        texts += ex.values(); seen |= set(ex)
lens = [n_tok(t) for t in texts]
print(json.dumps({"host": socket.gethostname(), "mode": mode, "texts": len(lens), "prompt_tokens": sum(lens) + PREFIX,
                  "avg_tokens_per_text": round(sum(lens) / max(len(lens), 1), 1), "prefix_tokens": PREFIX,
                  "generated_tokens": 0}))
