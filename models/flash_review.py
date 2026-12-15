#!/usr/bin/env python3
"""Flash-as-reviewer tier. The local 4B triages+ranks every signature (free, fast, offline, at scale); this sends
only the subset that matters -- the top-N by 4B score and/or the 4B's uncertain band -- to the cloud adjudicator
(deepseek-v4.1-flash) for a verdict. Final score = Flash where reviewed, else the 4B. Gets the frontier model's
judgment where it counts without paying to run it on all ~70k signatures a day produces.

Reuses cloud_adjudicate for the API call, so the cloud call is gated by Claude Code's bot-check classifier --
run this yourself (e.g. via `!`); the key comes from .env / auth.json (OPENCODE_API_KEY), as in cloud_adjudicate.

  ./flash_review.py datasets/invitationals5 --top 500 --band 0.3,0.7
  ./flash_review.py datasets/invitationals5 --top 500 --corrected datasets/invitationals5/labels_corrected.json
"""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import csv, json, os, sys, argparse, concurrent.futures, threading
import cloud_adjudicate as ca


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dataset")
    ap.add_argument("--top", type=int, default=0, help="review the N highest-4B-score signatures")
    ap.add_argument("--band", default="", help="also review signatures whose 4B score is in LO,HI (the uncertain band)")
    ap.add_argument("--provider", default="opencode-go", choices=list(ca.PROVIDERS))
    ap.add_argument("--model"); ap.add_argument("--context", action="store_true")
    ap.add_argument("--workers", type=int, default=8); ap.add_argument("--timeout", type=int, default=120)
    ap.add_argument("--corrected")
    a = ap.parse_args(); D = a.dataset
    URL, KEY_ID, DEFMODEL = ca.PROVIDERS[a.provider]; MODEL = a.model or DEFMODEL
    rows = list(csv.DictReader(open(os.path.join(D, "signatures.csv"))))
    for r in rows:
        r["p4b"] = float(r["p_malicious"] or 0)
    sel = set()
    if a.top:
        for r in sorted(rows, key=lambda r: -r["p4b"])[:a.top]:
            sel.add(r["signature"])
    if a.band:
        lo, hi = (float(x) for x in a.band.split(","))
        sel |= {r["signature"] for r in rows if lo <= r["p4b"] <= hi}
    review = [r for r in rows if r["signature"] in sel]
    print(f"{len(rows)} signatures; reviewing {len(review)} with {MODEL} "
          f"(top={a.top} band={a.band or '-'}) = {100*len(review)/max(1,len(rows)):.1f}% sent to cloud")
    src_ctx = ca.build_src_context(D) if a.context else {}
    cache_path = os.path.join(D, "review_" + MODEL.replace("/", "-").replace(".", "-") + ".jsonl")
    cache = {}
    if os.path.exists(cache_path):
        for l in open(cache_path):
            d = json.loads(l); cache[d["signature"]] = d["p"]
    todo = [r for r in review if r["signature"] not in cache]
    print(f"  {len(cache)} cached, {len(todo)} to review")
    k = ca.key(KEY_ID); lock = threading.Lock()

    def work(r):
        p, _ = ca.ask(ca.enrich(r["example"], src_ctx), k, URL, MODEL, a.timeout)
        with lock:
            with open(cache_path, "a") as f:
                f.write(json.dumps({"signature": r["signature"], "p": p}) + "\n")
        return r["signature"], p
    with concurrent.futures.ThreadPoolExecutor(max_workers=a.workers) as ex:
        for i, (s, p) in enumerate(ex.map(work, todo), 1):
            cache[s] = p
            if i % 25 == 0:
                print(f"  {i}/{len(todo)}", flush=True)

    out = os.path.join(D, "reviewed.csv")
    with open(out, "w", newline="") as fo:
        w = csv.writer(fo); w.writerow(["signature", "type", "p_4b", "p_flash", "p_final", "reviewed"])
        for r in rows:
            pf = cache.get(r["signature"])
            w.writerow([r["signature"], r["type"], f'{r["p4b"]:.4f}', "" if pf is None else f"{pf:.4f}",
                        f'{(pf if pf is not None else r["p4b"]):.4f}', int(pf is not None)])
    print(f"wrote {out} (p_final = Flash where reviewed, else 4B)")

    if a.corrected and os.path.exists(os.path.join(D, "labels.csv")):
        labs = [r for r in csv.DictReader(open(os.path.join(D, "labels.csv"))) if r["label"] in ("0", "1")]
        corr = json.load(open(a.corrected))
        fin = {r["signature"]: (cache[r["signature"]] if r["signature"] in cache else r["p4b"]) for r in rows}
        b4 = {r["signature"]: r["p4b"] for r in rows}

        def ev(name, sc):
            P = [sc[r["signature"]] for i, r in enumerate(labs) if r["signature"] in sc and int(corr[str(i)]) == 1]
            N = [sc[r["signature"]] for i, r in enumerate(labs) if r["signature"] in sc and int(corr[str(i)]) == 0]
            print(f"  {name:20} AUC={ca.auc(P,N):.3f}  FP={sum(p>=.5 for p in N)}  (n={len(P)+len(N)}, reviewed {sum(1 for r in labs if r['signature'] in cache)})")
        print("vs corrected labels:")
        ev("4B alone", b4); ev("4B + Flash review", fin)


if __name__ == "__main__":
    sys.exit(main())
