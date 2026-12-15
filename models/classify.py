#!/usr/bin/env python3
"""Use the cluster's gpt-oss as a one-token classifier ("any LLM as JEV"): no generation, just read the
probabilities of the answer tokens from a single forward pass.

How: build gpt-oss's harmony prompt by hand with a stub analysis message, ending at
`<|channel|>final<|message|>`, so the very next token is the answer. Ask for max_tokens=1 + top_logprobs, then
renormalise over the option tokens. Options get one token each (digits for yes/no, letters for multi-class);
the text goes before the question so the server's prompt cache makes the extra calls cheap.
Measured on the demo set (gpt-oss-20b, 3-Mac pipeline):
  - skipping analysis entirely: 5/10 (gpt-oss is trained to always reason first; answers skew to one code)
  - stub analysis, 1=yes/0=no: 8/10;  0=yes/1=no: 10/10  -> strong answer-code bias
  - so every question is asked with both codings (and options forward+reversed) and averaged (debias)

Backends (start with ./qclass.sh start, then keep ./qclass.sh tunnel running):
  fast (default) - qclassd.py on every Mac (localhost:8191-8193): Qwen3.5-4B, shared prompt prefix computed once
                   per question so only the text is read (~110 ms/text on a Mac; bulk splits texts across all 3)
  qwen           - same model via mlx_lm.server (localhost:8091-8093), re-reads the whole prompt (~250 ms)
  oss            - gpt-oss pipeline on localhost:8080 (./oss.sh start)
Demo set, measured from the MacBook over the tunnels:  qwen 10/10, 10/10 stable, ~260 ms;
                                                        oss   9/10,  7/10 stable, ~1030 ms. --url takes a comma list; the two debias calls go to different servers in parallel.
Stdlib only.
  ./classify.py "You won $5,000,000! Click here" -q "Is this email spam?"
  ./classify.py "Server down, fix ASAP" -q "What kind of message is this?" -o bug,feature,question,spam
  ./classify.py --demo            # labelled spam set: accuracy, confidence, latency, order-swap stability
  ./classify.py --file emails.txt -q "Is this spam?"   # bulk: one text per line, spread over all 3 Macs
Caveat: these are the model's raw next-token probabilities, not calibrated odds; check them against labels.
"""
import argparse, json, math, statistics, sys, time, urllib.request
from concurrent.futures import ThreadPoolExecutor

SYSTEM = ("<|start|>system<|message|>You are ChatGPT, a large language model trained by OpenAI.\n"
          "Knowledge cutoff: 2024-06\n\nReasoning: low\n\n# Valid channels: analysis, commentary, final. "
          "Channel must be included for every message.<|end|>")
DEVELOPER = ("<|start|>developer<|message|># Instructions\n\nYou are a classifier. Read the text, then answer the "
             "question with exactly one option token and nothing else.\n\n<|end|>")


ANALYSIS = ("<|start|>assistant<|channel|>analysis<|message|>I need to decide the answer to the question about the "
            "text, then output a single option token.<|end|>")


def _once(text, question, tokens, labels, menu, url, backend):
    user = f"Text:\n{text}\n\nQuestion: {question}\n{menu}"
    common = {"max_tokens": 1, "logprobs": True, "top_logprobs": 10, "temperature": 0}
    if backend == "qwen":  # chat template with reasoning off -> first token is the answer
        path, body = "/v1/chat/completions", {**common, "chat_template_kwargs": {"enable_thinking": False}, "messages": [
            {"role": "system", "content": "You are a classifier. Answer with exactly one option token and nothing else."},
            {"role": "user", "content": user}]}
    else:  # gpt-oss: hand-built harmony prompt ending at the final channel
        path, body = "/v1/completions", {**common, "prompt": SYSTEM + DEVELOPER + f"<|start|>user<|message|>{user}<|end|>"
                                                          + ANALYSIS + "<|start|>assistant<|channel|>final<|message|>"}
    t0 = time.time()
    req = urllib.request.Request(url + path, json.dumps(body).encode(), {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=300) as r:
        d = json.load(r)
    top = d["choices"][0]["logprobs"]["content"][0]["top_logprobs"]
    raw = {e["token"].strip(): math.exp(e["logprob"]) for e in top}
    p = {l: raw.get(t, 0.0) for t, l in zip(tokens, labels)}
    cov = sum(p.values())  # how much probability landed on a valid option (server logprobs are coarse; can read >100%)
    return ({l: v / cov for l, v in p.items()} if cov else {l: 1 / len(labels) for l in labels}), cov, time.time() - t0


DEFAULT_URLS = {"fast": "http://localhost:8191,http://localhost:8192,http://localhost:8193",
                "oss": "http://localhost:8080",
                "qwen": "http://localhost:8091,http://localhost:8092,http://localhost:8093"}


def _fast(texts, question, options, url):
    body = json.dumps({"question": question, "options": options, "texts": texts}).encode()
    with urllib.request.urlopen(urllib.request.Request(url + "/classify", body, {"Content-Type": "application/json"}),
                                timeout=600) as r:
        return json.load(r)["results"]


def classify(text, question, options=None, url=None, backend="fast", debias=None):
    """options: list of labels (None = yes/no). Returns (probs {label: p}, coverage, seconds).
    debias: also ask with the answer codes swapped / options reversed and average (cancels code bias, smoother
    probabilities, 2x the work). Default: on for oss (strong bias), off for qwen (10/10 with either coding)."""
    if backend == "fast":
        t0 = time.time()
        r = _fast([text], question, options, (url or DEFAULT_URLS["fast"]).split(",")[0])[0]
        return r["probs"], r["coverage"], time.time() - t0
    if debias is None:
        debias = backend == "oss"
    if options is None:
        runs = [(["1", "0"], ["yes", "no"], "Reply 1 for yes or 0 for no."),
                (["0", "1"], ["yes", "no"], "Reply 0 for yes or 1 for no.")]
    else:
        runs = []
        for opts in (list(options), list(reversed(options))):
            toks = [chr(ord("A") + i) for i in range(len(opts))]
            runs.append((toks, opts, "Options: " + ", ".join(f"{t}={l}" for t, l in zip(toks, opts))
                         + ". Reply with only the letter."))
    runs = runs if debias else runs[:1]
    urls = (url or DEFAULT_URLS[backend]).split(",")
    t0 = time.time()
    with ThreadPoolExecutor(len(runs)) as ex:  # parallel: different servers, or batched by one server
        results = list(ex.map(lambda ir: _once(text, question, *ir[1], urls[ir[0] % len(urls)], backend), enumerate(runs)))
    labels = results[0][0].keys()
    probs = {l: sum(r[0][l] for r in results) / len(results) for l in labels}
    return probs, min(r[1] for r in results), time.time() - t0


DEMO = [  # (email, is_spam)
    ("CONGRATULATIONS!!! You have won $5,000,000! Click here immediately to claim your prize!", 1),
    ("Hi Kaden, are we still meeting at 3pm tomorrow to go over the lab report?", 0),
    ("Your account has been suspended. Verify your password at http://secure-login-bank.xyz within 24h.", 1),
    ("Reminder: the research group meeting moved to room 204 this week.", 0),
    ("Cheap meds!!! No prescription needed, 90% off, buy now!!!", 1),
    ("Attached is the invoice for September. Let me know if you have questions. - Accounting", 0),
    ("You've been selected for a free iPhone 17. Just pay $1.99 shipping, limited time!", 1),
    ("Can you send me the slides from Monday's lecture? I missed class.", 0),
    ("Hot singles in your area want to meet you tonight, click to see photos", 1),
    ("The Mac mini cluster benchmark finished: 44 tok/s on gpt-oss-20b.", 0),
]


def demo(url, backend):
    right, confs, lat, stable = 0, [], [], 0
    classify("warm-up", "Is this spam?", url=url, backend=backend)  # first call pays the system-prompt prefill
    for text, y in DEMO:
        p, cov, s = classify(text, "Is this email spam?", url=url, backend=backend)
        # wording check: ask the negated question; a stable classifier flips its yes/no accordingly
        q, _, _ = classify(text, "Is this email NOT spam (legitimate)?", url=url, backend=backend)
        pred, pred2 = int(p["yes"] > 0.5), int(q["no"] > 0.5)
        right += pred == y; stable += pred == pred2; confs.append(max(p.values())); lat.append(s)
        print(f"{'OK ' if pred == y else 'BAD'} spam={p['yes']:6.1%} cov={cov:5.1%} {s*1000:5.0f}ms  {text[:60]}")
    n = len(DEMO)
    print(f"\naccuracy {right}/{n} | mean confidence {statistics.mean(confs):.1%} | stable under flipped wording "
          f"{stable}/{n} | latency p50 {statistics.median(lat)*1000:.0f}ms max {max(lat)*1000:.0f}ms")

    email = DEMO[2][0]
    print(f"\nseveral questions about one email (shared prefix -> prompt cache):\n  {email}")
    for qn in ["Is it spam?", "Is it phishing (trying to steal credentials)?", "Does it claim to be urgent?",
               "Does it contain a link?"]:
        p, cov, s = classify(email, qn, url=url, backend=backend)
        print(f"  {p['yes']:6.1%} yes  {s*1000:5.0f}ms  {qn}")


def bulk(lines, question, options, url, backend, workers):
    """Classify many texts at once, spread over every server URL; prints one JSON line per input."""
    urls = (url or DEFAULT_URLS[backend]).split(",")
    t0 = time.time()
    if backend == "fast":  # each Mac gets every len(urls)-th text, sent in batches of 200 (progress + no timeouts)
        res, done = [None] * len(lines), [0]

        def worker(i):
            idx = list(range(i, len(lines), len(urls)))
            for k in range(0, len(idx), 200):
                part = idx[k:k + 200]
                for j, r in zip(part, _fast([lines[j] for j in part], question, options, urls[i])):
                    res[j] = (r["probs"], r["coverage"])
                done[0] += len(part)
                print(f"# {done[0]}/{len(lines)} done, {done[0] / (time.time() - t0):.1f}/s", file=sys.stderr, flush=True)

        with ThreadPoolExecutor(len(urls)) as ex:
            list(ex.map(worker, range(len(urls))))
    else:
        with ThreadPoolExecutor(workers) as ex:
            futs = [ex.submit(classify, t, question, options, urls[i % len(urls)], backend) for i, t in enumerate(lines)]
            res = [f.result()[:2] for f in futs]
    for t, (p, cov) in zip(lines, res):
        print(json.dumps({"text": t, "probs": {k: round(v, 4) for k, v in p.items()}, "coverage": round(cov, 3)}))
    dt = time.time() - t0
    print(f"# {len(lines)} texts in {dt:.1f}s = {len(lines)/dt:.1f} texts/s over {len(urls)} server(s)", file=sys.stderr)


if __name__ == "__main__":
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("text", nargs="?")
    a.add_argument("-q", "--question", default="Is this spam?")
    a.add_argument("-o", "--options", help="comma-separated labels (default: yes/no)")
    a.add_argument("--backend", choices=["fast", "qwen", "oss"], default="fast")
    a.add_argument("--url", help="server URL(s), comma-separated (default depends on --backend)")
    a.add_argument("--demo", action="store_true")
    a.add_argument("--debias", action="store_true", help="average both answer codings (default only for oss)")
    a.add_argument("--file", help="bulk mode: classify every non-empty line of FILE ('-' = stdin), JSON lines out")
    a.add_argument("--workers", type=int, default=12, help="bulk mode: concurrent requests (default 12)")
    args = a.parse_args()
    opts = args.options.split(",") if args.options else None
    if args.file:
        src = sys.stdin if args.file == "-" else open(args.file)
        bulk([l.strip() for l in src if l.strip()], args.question, opts, args.url, args.backend, args.workers)
    elif args.demo:
        demo(args.url, args.backend)
    elif args.text:
        p, cov, s = classify(args.text, args.question, opts, args.url, args.backend, args.debias or None)
        for l, v in sorted(p.items(), key=lambda kv: -kv[1]):
            print(f"{v:7.2%}  {l}")
        print(f"(coverage {cov:.1%}, {s*1000:.0f} ms)")
    else:
        a.print_help()
