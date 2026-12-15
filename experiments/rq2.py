#!/usr/bin/env python3
"""RQ2 (docs/RQ2-PREREG.md): weight quantization x KV-cache quantization for the local 4B, on one 16 GB Mac.

  ./rq2.py --windows                         # build the long-context windows once (deterministic) -> datasets/v8/rq2/
  ./rq2.py --run URL[,URL...] [--only CFG]   # every config (or one), spread over the given qclassd servers
  ./rq2.py --eval                            # tables + the pre-registered decisions -> docs/RQ2-RESULTS.txt

Grid: Qwen3.5-4B weights 4-bit / 8-bit / 16-bit x KV cache full / 8-bit / 4-bit (qclassd POST /load kv_bits).
Short arm = the production task: inv5's 199 hand labels, A3's exact harness (same question, event text, menus D and AB).
Long arm = a needle test: windows of K tokens of benign-looking inv5 events with ONE hand-labelled event inside —
malicious (positive) or benign (negative) — asked "does this window contain attacker activity?"; plus a memory probe
at 32k / 64k tokens. The laptop drives the Macs over HTTP (as A3 did); results -> datasets/v8/rq2/<cfg>.jsonl."""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import argparse, json, os, queue, random, sys, threading, time, urllib.error, urllib.request

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
from a3 import QUESTION  # = day_classify.py's production question
from r5 import ci, load_hand, wci
from stats_ci import delong

W4 = ["mlx-community/Qwen3.5-4B-4bit"]
W8 = ["mlx-community/Qwen3.5-4B-8bit"]
W16 = ["mlx-community/Qwen3.5-4B-bf16", "Qwen/Qwen3.5-4B"]  # first that loads wins (the original repo is BF16)
CONFIGS = [  # (name, repos, kv_bits) — reference first; 16-bit last (largest download)
    ("w4-kvF", W4, None), ("w4-kv8", W4, 8), ("w4-kv4", W4, 4),
    ("w8-kvF", W8, None), ("w8-kv8", W8, 8), ("w8-kv4", W8, 4),
    ("w16-kvF", W16, None), ("w16-kv8", W16, 8), ("w16-kv4", W16, 4),
]
REF = "w4-kvF"
LONG_Q = ("Does this window of network events contain malicious or attacker activity (for example scanning, brute "
          "force, exploitation, command-and-control, lateral movement, or data exfiltration)?")
SIZES = (1000, 4000, 16000)   # long-arm accuracy sizes, NOMINAL (sized at ~4 chars/token; this text is ~1.9, so the
                              # real windows are ~2.2k / 8.5k / 33k tokens and the probes 66k / 135k - see the prereg)
PROBE = (32000, 65000)        # memory probe: one window each, does it fit and how long does it take
N_PER_CLASS = 10              # windows per class per size (same windows for every config: paired)
MARGIN = 0.03                 # pre-registered equivalence margin on AUC
FILLER_P = 0.2               # filler = 4B score below this (~lowest 10 %); was 0.05 = only 5 sigs (pre-run fix, see prereg)
OUT = os.environ.get("RQ2_OUT") or os.path.join(HERE, "datasets", "v8", "rq2")  # env override: tests


def post(url, path, obj, timeout):
    req = urllib.request.Request(url + path, json.dumps(obj).encode(), {"Content-Type": "application/json"})
    try:
        return json.load(urllib.request.urlopen(req, timeout=timeout))
    except urllib.error.HTTPError as e:  # qclassd answers 500 (load) / 507 (out of memory) with a JSON error body
        try:
            return json.load(e)
        except Exception:
            return {"error": f"HTTP {e.code}"}


def ask(url, question, texts, options, menu="D", timeout=900):
    return post(url, "/classify", {"question": question, "options": options, "menu": menu, "texts": texts}, timeout)


def load(url, repos, kv):
    last = None
    for repo in repos:
        r = post(url, "/load", {"model": repo, "kv_bits": kv}, timeout=7200)  # blocks through a download
        if "error" not in r and r.get("model") == repo and r.get("kv_bits") == kv:
            return r
        last = r
    raise RuntimeError(f"could not load {repos} kv_bits={kv}: {last}")


def pm(r, k):  # no answer token where expected (coverage < 5 %) -> 0.5, as in A3
    return r["probs"][k] if r and r.get("probs") else 0.5


# ---------- long-context windows ----------
def build_windows(base, seed=1):
    import csv
    hand = load_hand(base)
    hsig = {h[0] for h in hand}
    sigs = list(csv.DictReader(open(os.path.join(base, "invitationals5", "signatures.csv"))))
    filler = [r["example"] for r in sigs if r["signature"] not in hsig and float(r["p_malicious"] or 1) < FILLER_P]
    pos = [h for h in hand if h[3] == 1]; neg = [h for h in hand if h[3] == 0]
    rnd = random.Random(seed)
    wins = []
    for size in SIZES + PROBE:
        n = N_PER_CLASS if size in SIZES else 1
        for label, pool in ((1, pos), (0, neg)) if size in SIZES else ((1, pos),):
            for k in range(n):
                needle = rnd.choice(pool)
                body, chars = [], 0
                while chars < 4 * size:
                    line = rnd.choice(filler); body.append(line); chars += len(line) + 1
                at = rnd.randrange(len(body) + 1)
                body.insert(at, needle[2])
                wins.append({"id": f"{size}-{label}-{k}", "size": size, "label": label, "needle": needle[0],
                             "pos": round(at / len(body), 3), "chars": chars + len(needle[2]), "text": "\n".join(body)})
    os.makedirs(OUT, exist_ok=True)
    json.dump({"seed": seed, "filler_pool": len(filler), "windows": wins}, open(os.path.join(OUT, "windows.json"), "w"))
    print(f"{len(wins)} windows ({len(filler)} filler events, 4B p < {FILLER_P}, not hand-labelled) -> {OUT}/windows.json")


# ---------- one config ----------
def run_config(url, cfg, base, log=print):
    name, repos, kv = cfg
    out = os.path.join(OUT, f"{name}.jsonl")
    if os.path.exists(out):
        return log(f"{name}: done already ({out})")
    r = load(url, repos, kv)
    log(f"{name}: serving {r['model']} kv_bits={r['kv_bits']} on {url}")
    hand = load_hand(base)
    rows, peak, t0 = [], 0.0, time.time()
    for i in range(0, len(hand), 20):                                   # short arm (A3's harness)
        b = hand[i:i + 20]; texts = [h[2] for h in b]
        d = ask(url, QUESTION, texts, None, "D")
        x = ask(url, QUESTION, texts, ["malicious", "benign"]); y = ask(url, QUESTION, texts, ["benign", "malicious"])
        for resp in (d, x, y):
            if "error" in resp:
                raise RuntimeError(f"{name}: short arm failed: {resp['error']}")
            peak = max(peak, resp.get("peak_gb") or 0)
        for h, rd, rx, ry in zip(b, d["results"], x["results"], y["results"]):
            rows.append({"arm": "short", "sig": h[0], "D": pm(rd, "yes"),
                         "AB": (pm(rx, "malicious") + pm(ry, "malicious")) / 2,
                         "cov_D": rd["coverage"], "cov_AB": (rx["coverage"] + ry["coverage"]) / 2})
    t_short = time.time() - t0
    peak_short = peak                                                   # the production task's memory, alone
    wins = json.load(open(os.path.join(OUT, "windows.json")))["windows"]
    failed_at = None
    for w in sorted(wins, key=lambda w: w["size"]):                     # long arm, smallest first
        if failed_at and w["size"] >= failed_at:
            rows.append({"arm": "long", "id": w["id"], "size": w["size"], "label": w["label"], "oom": True}); continue
        t1 = time.time()
        resp = ask(url, LONG_Q, [w["text"]], None, "D", timeout=3600)
        if "error" in resp:
            failed_at = w["size"]
            log(f"{name}: long window {w['id']} failed ({resp['error'][:80]}); skipping sizes >= {w['size']}")
            rows.append({"arm": "long", "id": w["id"], "size": w["size"], "label": w["label"], "oom": True,
                         "error": resp["error"][:200]}); continue
        peak = max(peak, resp.get("peak_gb") or 0)
        rows.append({"arm": "long", "id": w["id"], "size": w["size"], "label": w["label"],
                     "p": pm(resp["results"][0], "yes"), "cov": resp["results"][0]["coverage"],
                     "s": round(time.time() - t1, 2), "peak_gb": resp.get("peak_gb")})
    meta = {"name": name, "model": r["model"], "kv_bits": kv, "server": url, "n_short": len(hand),
            "s_short": round(t_short, 1), "s_per_sig_3asks": round(t_short / len(hand), 3), "peak_gb": peak, "peak_short_gb": peak_short,
            "finished": time.strftime("%Y-%m-%d %H:%M")}
    with open(out + ".tmp", "w") as f:
        f.write(json.dumps({"_meta": meta}) + "\n")
        for row in rows:
            f.write(json.dumps(row) + "\n")
    os.replace(out + ".tmp", out)
    log(f"{name}: done in {time.time() - t0:.0f} s (short {t_short:.0f} s, peak {peak} GB) -> {out}")


def run_all(urls, base, only=None):
    if not os.path.exists(os.path.join(OUT, "windows.json")):
        build_windows(base)
    q = queue.Queue()
    for c in CONFIGS:
        if not only or c[0] in only:
            q.put(c)
    lock = threading.Lock()
    status_p = os.path.join(OUT, "status.log")

    def log(msg):
        with lock:
            line = f"[{time.strftime('%H:%M:%S')}] {msg}"
            print(line, flush=True)
            with open(status_p, "a") as f:
                f.write(line + "\n")

    def worker(url):
        while True:
            try:
                cfg = q.get_nowait()
            except queue.Empty:
                return
            try:
                run_config(url, cfg, base, log)
            except Exception as e:
                log(f"{cfg[0]}: FAILED on {url}: {e}")

    ts = [threading.Thread(target=worker, args=(u,)) for u in urls]
    for t in ts:
        t.start()
    for t in ts:
        t.join()


# ---------- evaluation ----------
def auc(y, s):
    pos = [v for v, t in zip(s, y) if t]; neg = [v for v, t in zip(s, y) if not t]
    if not pos or not neg:
        return float("nan")
    return sum((p > n) + 0.5 * (p == n) for p in pos for n in neg) / (len(pos) * len(neg))


def paired_diff_ci(y, a, b, n=2000, seed=0):
    """95 % paired bootstrap CI of AUC(a) - AUC(b) on the same items."""
    rnd = random.Random(seed); ds = []
    for _ in range(n):
        ix = [rnd.randrange(len(y)) for _ in y]
        yy = [y[i] for i in ix]
        if 0 < sum(yy) < len(yy):
            ds.append(auc(yy, [a[i] for i in ix]) - auc(yy, [b[i] for i in ix]))
    ds.sort()
    return ds[int(0.025 * len(ds))], ds[int(0.975 * len(ds)) - 1]


def prf(y, s, thr=0.5):
    tp = sum(1 for t, v in zip(y, s) if t and v >= thr); fp = sum(1 for t, v in zip(y, s) if not t and v >= thr)
    fn = sum(1 for t, v in zip(y, s) if t and v < thr); tn = sum(1 for t, v in zip(y, s) if not t and v < thr)
    p = tp / (tp + fp) if tp + fp else 0.0; r = tp / (tp + fn) if tp + fn else 0.0
    return p, r, (2 * p * r / (p + r) if p + r else 0.0), (fp / (fp + tn) if fp + tn else 0.0)


def evaluate(base, out_txt):
    hand = load_hand(base)
    sigs = [h[0] for h in hand]; y = [h[3] for h in hand]; w = [h[6] for h in hand]
    runs, meta, longr = {}, {}, {}
    for name, _, _ in CONFIGS:
        p = os.path.join(OUT, f"{name}.jsonl")
        if not os.path.exists(p):
            continue
        rows = [json.loads(l) for l in open(p)]
        meta[name] = rows[0]["_meta"]
        d = {r["sig"]: r for r in rows[1:] if r["arm"] == "short"}
        runs[name] = {m: [d[s][m] for s in sigs] for m in ("D", "AB")}
        runs[name]["cov"] = sum(d[s]["cov_AB"] for s in sigs) / len(sigs)
        longr[name] = [r for r in rows[1:] if r["arm"] == "long"]
    lines = []
    say = lambda s="": (print(s), lines.append(s))
    say(f"== RQ2 on the inv5 hand labels: {len(y)} signatures, {sum(y)} malicious; menu AB (debiased) primary ==")
    say(f"   configs measured: {len(runs)} of {len(CONFIGS)}" + ("" if REF in runs else f" — reference {REF} missing"))
    say(f"\n  {'config':<9}{'model':<34}{'cov':>5}  {'AUC AB [95% CI]':<22}{'whole-day':<22}{'D AUC':>6}"
        f"{'P':>6}{'R':>6}{'F1':>6}{'FPR':>6}{'s/sig':>7}{'peak GB':>8}{'short GB':>9}")
    for name, r in runs.items():
        P, R, F, FPR = prf(y, r["AB"]); m = meta[name]
        say(f"  {name:<9}{m['model'][:33]:<34}{r['cov']:>5.2f}  {ci(y, r['AB']):<22}{wci(y, r['AB'], w):<22}"
            f"{auc(y, r['D']):>6.3f}{P:>6.2f}{R:>6.2f}{F:>6.2f}{FPR:>6.2f}{m['s_per_sig_3asks'] / 3:>7.3f}{m['peak_gb']:>8.2f}{(m.get('peak_short_gb') or float('nan')):>9.2f}")
    if REF in runs:
        say(f"\n  paired vs {REF} (AB): ΔAUC, 95 % paired bootstrap CI, DeLong p")
        for name, r in runs.items():
            if name == REF:
                continue
            a1, a0, _, p = delong(y, r["AB"], runs[REF]["AB"])
            lo, hi = paired_diff_ci(y, r["AB"], runs[REF]["AB"])
            say(f"    {name:<9} {a1 - a0:+.3f}  [{lo:+.3f}, {hi:+.3f}]  p = {p:.3f}")
        say(f"\n  PRIMARY (pre-registered; 'no meaningful loss' if the CI's lower bound > -{MARGIN}; Holm over the two):")
        prim = [("P1 weights", "w16-kvF", "w4-kvF"), ("P2 KV cache", "w4-kv4", "w4-kvF")]
        res = []
        for label, a, b in prim:
            if a in runs and b in runs:
                a1, a0, _, p = delong(y, runs[a]["AB"], runs[b]["AB"])
                lo, hi = paired_diff_ci(y, runs[a]["AB"], runs[b]["AB"])
                res.append((label, a, b, a1 - a0, lo, hi, p))
        for k, (label, a, b, dlt, lo, hi, p) in enumerate(sorted(res, key=lambda t: t[6])):
            ph = min(1.0, p * (len(res) - k))
            verdict = "no meaningful loss" if lo > -MARGIN else "loss not ruled out"
            if hi < 0 and ph < 0.05:
                verdict = "significant LOSS"
            say(f"    {label}: {a} − {b} = {dlt:+.3f} [{lo:+.3f}, {hi:+.3f}], DeLong p = {p:.3f} (Holm {ph:.3f}) -> {verdict}")
    say("\n  LONG ARM — needle in a window (menu D, one pass): AUC per size (n = 20 windows: 10 with a malicious needle)")
    say("  (sizes are nominal; real tokens: 1k = ~2.2k, 4k = ~8.5k, 16k = ~33k, probes 32k = 66k and 65k = 135k)")
    say(f"  {'config':<9}" + "".join(f"{str(s // 1000) + 'k AUC':>10}{'s/win':>7}" for s in SIZES)
        + "".join(f"{str(s // 1000) + 'k probe':>20}" for s in PROBE))
    for name, rows in longr.items():
        cells = ""
        for s in SIZES:
            rr = [r for r in rows if r["size"] == s]
            if any(r.get("oom") for r in rr):
                cells += f"{'OOM':>10}{'':>7}"; continue
            a = auc([r["label"] for r in rr], [r["p"] for r in rr])
            cells += f"{a:>10.3f}{sum(r['s'] for r in rr) / max(1, len(rr)):>7.1f}"
        for s in PROBE:
            rr = [r for r in rows if r["size"] == s]
            cells += f"{('OOM' if not rr or rr[0].get('oom') else f"{rr[0]['s']:.0f} s / {rr[0]['peak_gb']:.1f} GB"):>20}"
        say(f"  {name:<9}{cells}")
    with open(out_txt, "w") as f:
        f.write("\n".join(lines) + "\n")
    print(f"\n-> {out_txt}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default=os.path.join(HERE, "datasets"))
    ap.add_argument("--windows", action="store_true"); ap.add_argument("--run"); ap.add_argument("--only")
    ap.add_argument("--eval", action="store_true")
    ap.add_argument("--out", default=os.path.join(HERE, "docs", "RQ2-RESULTS.txt"))
    a = ap.parse_args()
    if a.windows:
        return build_windows(a.base)
    if a.run:
        return run_all([u.rstrip("/") for u in a.run.split(",")], a.base, a.only.split(",") if a.only else None)
    if a.eval:
        return evaluate(a.base, a.out)
    ap.print_help()


if __name__ == "__main__":
    sys.exit(main())
