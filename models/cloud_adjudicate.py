#!/usr/bin/env python3
"""Cloud adjudicator: score each event's P(malicious) with a small reasoning model on OpenRouter
(default deepseek/deepseek-v4.1-flash-1017), for use as a silver-label source on unlabelled events and
as a reproducible, scripted cloud data point (unlike the in-session Opus run in cloud_compare.py).

Key comes from opencode's auth (~/.local/share/opencode/auth.json, provider "openrouter"); nothing is printed.
Results are cached per signature in <dataset>/flash_preds.jsonl so re-runs don't re-pay. With a labels.csv
present it reports AUC + accuracy vs gold (and vs corrected labels if --corrected is given).

  ./cloud_adjudicate.py datasets/invitationals5                       # validate against the 199 hand labels
  ./cloud_adjudicate.py datasets/invitationals5 --corrected datasets/invitationals5/labels_corrected.json
  ./cloud_adjudicate.py datasets/invitationals6-v7 --sample 300       # silver-label a stratified sample (by type,
                                                                      # CONN split by subtype) of an unlabelled event
  ./cloud_adjudicate.py datasets/invitationals6 --sigs datasets/invitationals6/cascade_route.txt
                                                                      # exactly these signatures (A4 cascade, one per line)
"""
import csv, json, os, sys, re, argparse, urllib.request, concurrent.futures, threading, random, collections, gzip


def _load_env():  # load KEY=VALUE lines from a gitignored .env beside this script (for OPENCODE_API_KEY etc.)
    p = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".env")
    if os.path.exists(p):
        for ln in open(p):
            ln = ln.strip()
            if ln and not ln.startswith("#") and "=" in ln:
                k, _, v = ln.partition("=")
                os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


_load_env()

# provider -> (chat-completions URL, auth.json key id, model id). opencode-go uses the user's opencode subscription
# (no per-call billing); openrouter bills per token and needs account credit.
PROVIDERS = {
    "opencode-go": ("https://opencode.ai/inference/go/openai/v1/chat/completions", "opencode-go", "deepseek-v4.1-flash"),
    "openrouter": ("https://openrouter.ai/api/v1/chat/completions", "openrouter", "deepseek/deepseek-v4.1-flash-1017"),
}
SYSTEM = (
    "You are a senior SOC analyst adjudicating network-security events from the WRCCDC cyber-defense "
    "competition. Context you must use: ~25 blue teams each run identical services on 10.100.101-125.x. "
    "An external SCORING ENGINE repeatedly connects to every team's standard service ports (80,443,22,25,445,"
    "53,...) to check uptime -- on the wire one scoring source looks like a broad host sweep, but it is BENIGN "
    "(reaches many teams, service ports only, connections complete, no attack tooling). A separate RED TEAM "
    "runs real attacks: port/vuln scans with attack tools (nmap, gobuster, sqlmap, nikto, hydra), brute force, "
    "exploitation, C2 beacons, lateral movement, exfiltration. Judge whether the event reflects RED-TEAM "
    "MALICIOUS activity (not the scoring engine, not normal service traffic). Reason briefly, then end with "
    "exactly one line: 'SCORE: <p>' where <p> is your probability from 0.00 (benign) to 1.00 (malicious)."
)
_lock = threading.Lock()


def key(key_id):
    if key_id == "opencode-go" and os.environ.get("OPENCODE_API_KEY"):
        return os.environ["OPENCODE_API_KEY"]  # a freshly-minted key, without editing auth.json
    if key_id == "openrouter" and os.environ.get("OPENROUTER_API_KEY"):
        return os.environ["OPENROUTER_API_KEY"]
    a = json.load(open(os.path.expanduser("~/.local/share/opencode/auth.json")))[key_id]
    return a.get("key") or a.get("apiKey")


# opencode-go's gateway is fronted by Cloudflare and rejects the default python-urllib User-Agent; an OpenAI-compatible
# client is expected to send one (override with env ADJ_UA if the gateway wants a specific client string).
UA = os.environ.get("ADJ_UA", "opencode/2.2.0")
import uuid
SESSION = "sess_" + uuid.uuid4().hex  # opencode-go requires an x-opencode-session header to route the request


def ask(text, k, url, model, timeout=120):
    body = {"model": model, "temperature": 0, "max_tokens": 1200,
            "messages": [{"role": "system", "content": SYSTEM},
                         {"role": "user", "content": "Event:\n" + text + "\n\nAdjudicate."}]}
    req = urllib.request.Request(url,
        data=json.dumps(body).encode(),
        headers={"Authorization": f"Bearer {k}", "Content-Type": "application/json", "User-Agent": UA,
                 "x-opencode-session": SESSION, "HTTP-Referer": "https://github.com/soc-llm", "X-Title": "soc-llm adjudicate"})
    r = json.load(urllib.request.urlopen(req, timeout=timeout))
    msg = r["choices"][0]["message"]["content"] or ""
    m = re.findall(r"SCORE:\s*([01](?:\.\d+)?)", msg)
    if not m:  # fall back to the last bare 0..1 float in the reply
        m = re.findall(r"\b(0?\.\d+|1\.0+|0|1)\b", msg)
    p = float(m[-1]) if m else 0.5
    return max(0.0, min(1.0, p)), r.get("usage", {}).get("cost", 0.0)


_IP = re.compile(r'(\d+\.\d+\.\d+\.\d+)')
_CTX_ATK = re.compile(r'user_agent=(gobuster|sqlmap|wpscan|nmap|nikto|hydra)|note=|category=', re.I)


def build_src_context(D):
    """Per-source day-wide footprint from events.jsonl.gz: how many distinct teams it touched, its event volume,
    and whether it shows any attacker evidence. This is exactly the signal that separates the scoring engine
    (many teams, no red evidence) from a scanner, and gives HTTP sources context a single event lacks."""
    path = os.path.join(D, "events.jsonl.gz")
    if not os.path.exists(path):
        return {}
    foot = collections.defaultdict(lambda: {"teams": set(), "n": 0, "red": 0})
    for l in gzip.open(path, "rt"):
        e = json.loads(l); s = e.get("src")
        if not s:
            continue
        f = foot[s]; f["n"] += 1
        m = re.match(r'10\.100\.(\d+)\.', e.get("dst") or "")
        if m and 101 <= int(m.group(1)) <= 199:
            f["teams"].add(int(m.group(1)))
        if e.get("type") in ("ALERT", "NOTICE") or _CTX_ATK.search(e.get("text", "")):
            f["red"] += 1
    return {s: f"[day context] source {s}: touched {len(f['teams'])} distinct team networks, {f['n']} events today, "
               f"{'HAS attacker evidence (alerts/notices/attack-tool user-agents)' if f['red'] else 'no attacker evidence all day'}."
            for s, f in foot.items()}


def enrich(ex, src_ctx):
    if not src_ctx:
        return ex
    m = _IP.search(ex)  # the example's source IP is the first address in the line
    c = src_ctx.get(m.group(1)) if m else None
    return ex + "\n" + c if c else ex


def stratum(sig, typ):
    """Stratify by event type, splitting CONN by its subtype (host-sweep, port-scan, ...) so the known-important
    scoring-vs-scanning cases are each represented rather than drowned by whatever class is most frequent."""
    try:
        s = json.loads(sig)
        if typ == "CONN" and len(s) > 1:
            return f"CONN/{s[1]}"
    except Exception:
        pass
    return typ


def stratified(triples, n, floor=3, seed=0):
    """triples: (signature, example, type). Give each stratum a floor (capped by availability), then split the
    remaining budget across strata in proportion to their leftover size; random within each stratum."""
    rnd = random.Random(seed)
    strata = collections.defaultdict(list)
    for sig, ex, typ in triples:
        strata[stratum(sig, typ)].append((sig, ex))
    f = min(floor, max(1, n // max(1, len(strata))))  # don't let floors alone blow the budget
    alloc = {k: min(len(v), f) for k, v in strata.items()}
    cap = {k: len(v) - alloc[k] for k, v in strata.items()}; left = sum(cap.values())
    rem = max(0, n - sum(alloc.values()))
    if left and rem:
        for k in strata:
            alloc[k] = min(len(strata[k]), alloc[k] + int(round(rem * cap[k] / left)))
    out = []
    for k, v in strata.items():
        out += rnd.sample(v, min(alloc[k], len(v)))
    rnd.shuffle(out)
    return out[:n]


def auc(pos, neg):
    allv = sorted([(v, 1) for v in pos] + [(v, 0) for v in neg]); rs = i = 0
    while i < len(allv):
        j = i
        while j < len(allv) and allv[j][0] == allv[i][0]:
            j += 1
        r = (i + j - 1) / 2.0 + 1
        for v, y in allv[i:j]:
            if y == 1:
                rs += r
        i = j
    n1 = len(pos); n0 = len(neg)
    return (rs - n1 * (n1 + 1) / 2) / (n1 * n0) if n1 and n0 else float("nan")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dataset"); ap.add_argument("--sample", type=int, default=0)
    ap.add_argument("--corrected"); ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--provider", default="opencode-go", choices=list(PROVIDERS))
    ap.add_argument("--model", help="override the provider's default model (e.g. glm-5.2, qwen3.8-max)")
    ap.add_argument("--context", action="store_true", help="inject per-source day-wide footprint (needs events.jsonl.gz)")
    ap.add_argument("--floor", type=int, default=3, help="min signatures per stratum in a stratified --sample")
    ap.add_argument("--random", action="store_true", help="plain random --sample instead of stratified-by-type")
    ap.add_argument("--timeout", type=int, default=120, help="per-call read timeout (raise for slow reasoning models)")
    ap.add_argument("--sigs", help="file of signatures (one per line) to score instead of labels / sample (cascade.py --route)")
    a = ap.parse_args()
    D = a.dataset
    URL, KEY_ID, DEFMODEL = PROVIDERS[a.provider]
    MODEL = a.model or DEFMODEL
    src_ctx = build_src_context(D) if a.context else {}
    if a.context and not src_ctx:
        print("warning: --context set but no events.jsonl.gz found; proceeding without context", file=sys.stderr)
    sig2ex = {r["signature"]: r["example"] for r in csv.DictReader(open(os.path.join(D, "signatures.csv")))}
    labs = None
    lp = os.path.join(D, "labels.csv")
    if a.sigs:
        want = [l.rstrip("\n") for l in open(a.sigs) if l.strip()]
        rows = [(s, sig2ex[s]) for s in want if s in sig2ex]
        if len(rows) < len(want):
            print(f"warning: {len(want) - len(rows)} signatures in --sigs are not in signatures.csv", file=sys.stderr)
    elif os.path.exists(lp):
        labs = [r for r in csv.DictReader(open(lp)) if r["label"] in ("0", "1")]
        rows = [(r["signature"], sig2ex.get(r["signature"], r.get("example", ""))) for r in labs]
    else:
        allrows = list(csv.DictReader(open(os.path.join(D, "signatures.csv"))))
        if a.sample and len(allrows) > a.sample and not a.random:
            rows = stratified([(r["signature"], r["example"], r["type"]) for r in allrows], a.sample, a.floor)
        elif a.sample and len(allrows) > a.sample:
            rows = random.Random(0).sample([(r["signature"], r["example"]) for r in allrows], a.sample)
        else:
            rows = [(r["signature"], r["example"]) for r in allrows]

    # default run (provider default model, no context) keeps the original flash_preds.jsonl; variants get their own file
    if a.model or a.context:
        slug = re.sub(r'[^a-z0-9]+', '-', MODEL.lower()).strip('-') + ("-ctx" if a.context else "")
        cache_path = os.path.join(D, f"preds_{slug}.jsonl")
    else:
        cache_path = os.path.join(D, "flash_preds.jsonl")
    print(f"model={MODEL} context={bool(src_ctx)} cache={os.path.basename(cache_path)}")
    cache = {}
    if os.path.exists(cache_path):
        for l in open(cache_path):
            d = json.loads(l); cache[d["signature"]] = d["p"]
    todo = [(s, ex) for s, ex in rows if s not in cache]
    print(f"{os.path.basename(D.rstrip('/'))}: {len(rows)} events, {len(cache)} cached, {len(todo)} to score with {MODEL}")

    k = key(KEY_ID); cost = [0.0]
    def work(se):
        s, ex = se
        p, c = ask(enrich(ex, src_ctx), k, URL, MODEL, a.timeout)
        with _lock:
            cost[0] += c
            with open(cache_path, "a") as f:
                f.write(json.dumps({"signature": s, "p": p}) + "\n")
        return s, p
    with concurrent.futures.ThreadPoolExecutor(max_workers=a.workers) as ex:
        for i, (s, p) in enumerate(ex.map(work, todo), 1):
            cache[s] = p
            if i % 25 == 0:
                print(f"  {i}/{len(todo)}  (cost so far ${cost[0]:.4f})", flush=True)
    print(f"done. this run cost ${cost[0]:.4f} for {len(todo)} calls")

    if labs and not a.sigs:
        def report(tag, ys):
            ps = [cache[r["signature"]] for r in labs]
            pos = [p for p, y in zip(ps, ys) if y == 1]; neg = [p for p, y in zip(ps, ys) if y == 0]
            acc = sum((p >= 0.5) == (y == 1) for p, y in zip(ps, ys)) / len(ys)
            fp = sum(p >= 0.5 and y == 0 for p, y in zip(ps, ys))
            print(f"  [{tag}] n={len(ys)} mal={sum(ys)}  AUC={auc(pos,neg):.3f}  acc={acc:.3f}  FP={fp}")
        report("as-is labels", [int(r["label"]) for r in labs])
        if a.corrected:
            c = json.load(open(a.corrected)); report("corrected labels", [int(c[str(i)]) for i in range(len(labs))])


if __name__ == "__main__":
    sys.exit(main())
