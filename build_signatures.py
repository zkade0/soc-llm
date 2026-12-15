#!/usr/bin/env python3
"""Build signatures.csv from ingested events, with NO LLM -- the dedup half of day_classify.py.

One row per distinct signature (keeping the longest example text, as day_classify does), in the same column
format day_classify writes, but with the p_malicious / p_context columns left blank (fill them later by
running the 4B classifier). Lets cloud_adjudicate.py run on freshly-ingested events that have no dataset yet.

Reads events/*.jsonl.gz (the day_ingest layout) or a single events.jsonl.gz. To cover a whole event whose
shards live on several Macs, gather their events/ into one dir first, then point this at it.

  build_signatures.py ~/wrccdc/quals            # -> ~/wrccdc/quals/signatures.csv
  build_signatures.py EVTDIR --out some.csv
"""
import csv, glob, gzip, json, os, sys, argparse, datetime


def iso(ts):
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).isoformat()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dir", help="dir with events/*.jsonl.gz (or an events.jsonl.gz)")
    ap.add_argument("--out", help="output csv (default <dir>/signatures.csv)")
    a = ap.parse_args()
    files = sorted(glob.glob(os.path.join(a.dir, "events", "*.jsonl.gz"))) or \
        sorted(glob.glob(os.path.join(a.dir, "events.jsonl.gz")))
    if not files:
        print("no events/*.jsonl.gz or events.jsonl.gz under", a.dir, file=sys.stderr); return 1
    sigs = {}; n_ev = 0
    for f in files:
        for l in gzip.open(f, "rt"):
            r = json.loads(l); n_ev += 1
            s = sigs.setdefault(r["sig"], {"type": r["type"], "n": 0, "hosts": set(),
                                           "first": r["ts"], "last": r["ts"], "ex": ""})
            s["n"] += 1; s["hosts"].add(r.get("src"))
            if r["ts"] < s["first"]: s["first"] = r["ts"]
            if r["ts"] > s["last"]: s["last"] = r["ts"]
            if len(r["text"]) > len(s["ex"]): s["ex"] = r["text"]  # longest example carries the most signal
    out = a.out or os.path.join(a.dir, "signatures.csv")
    with open(out, "w", newline="") as c:
        w = csv.writer(c)
        w.writerow(["p_malicious", "p_context", "type", "signature", "events", "source_hosts", "first_seen", "last_seen", "example"])
        for k, s in sorted(sigs.items(), key=lambda kv: -kv[1]["n"]):
            w.writerow(["", "", s["type"], k, s["n"], len(s["hosts"]), iso(s["first"]), iso(s["last"]), s["ex"]])
    print(f"{n_ev} events in {len(files)} files -> {len(sigs)} signatures -> {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
