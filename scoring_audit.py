#!/usr/bin/env python3
"""Audit CONN host-sweep signatures against the scoring-engine rule (docs/LABELING.md), for any event dir.

For each host-sweep source it measures the day-wide evidence the rule needs — teams reached, red evidence
(attack-tool UA / Suricata alert / Zeek notice), service-ports-only, established-connection fraction — and
classifies the sweep as benign scoring engine or malicious scan. With a labels.csv present it also flags
rows whose hand label disagrees with the rule.

Needs only Zeek-derived output (no LLM): events.jsonl.gz + netmap.json in the dataset dir. Use it to (a)
re-audit Inv5's labels and (b) check the rule generalizes to other events (Quals, Inv2-4, Inv6).

  ./scoring_audit.py datasets/invitationals5        # audits labels too, writes <dir>/scoring_audit.csv
  ./scoring_audit.py datasets/invitationals6-v7     # no labels: just reports the sweep breakdown
"""
import csv, json, collections, re, gzip, os, sys

SERVICE = {"80", "22", "443", "445", "25", "53", "110", "143", "3306", "8080", "3389", "993", "995", "21"}
ATTACK = re.compile(r'user_agent=(gobuster|sqlmap|wpscan|nmap|nikto|hydra)|note=|category=', re.I)


def sigof(s):
    try: return json.loads(s)
    except Exception: return None


def ports(ex):
    m = re.search(r'top ports ([^;]+)', ex)
    return [p.split('/')[0] for p in (m.group(1).split(',') if m else []) if p]


def established_frac(ex):
    m = re.search(r'states ([^;]+)', ex); tot = ok = 0
    if m:
        for kv in m.group(1).split(','):
            k, _, v = kv.partition(':')
            if v.strip().isdigit():
                n = int(v); tot += n
                if k.strip() in ("SF", "S1", "RSTR", "RSTO"): ok += n
    return ok / tot if tot else 0.0


def main():
    if len(sys.argv) < 2:
        print(__doc__); return 1
    D = sys.argv[1]
    role = {}
    nmp = os.path.join(D, "netmap.json")
    if os.path.exists(nmp):
        role = {n[0]: n[1] for n in json.load(open(nmp))["nodes"]}

    # collect host-sweep source IPs from events (works with or without labels)
    sweep_src = set()
    for l in gzip.open(os.path.join(D, "events.jsonl.gz"), "rt"):
        e = json.loads(l)
        if e.get("type") == "CONN":
            s = sigof(e.get("sig", ""))
            if s and len(s) > 1 and s[1] == "host-sweep":
                sweep_src.add(e["src"])

    # day-wide footprint of each sweep source
    foot = {ip: {"teams": set(), "red": 0} for ip in sweep_src}
    for l in gzip.open(os.path.join(D, "events.jsonl.gz"), "rt"):
        e = json.loads(l); s = e.get("src")
        if s in foot:
            d = e.get("dst") or ""; m = re.match(r'10\.100\.(\d+)\.', d)
            if m and 101 <= int(m.group(1)) <= 199: foot[s]["teams"].add(int(m.group(1)))
            if e["type"] in ("ALERT", "NOTICE") or ATTACK.search(e.get("text", "")): foot[s]["red"] += 1

    def is_scoring(ip, ex):
        f = foot.get(ip, {"teams": set(), "red": 0})
        svc = all(p in SERVICE for p in ports(ex))
        return len(f["teams"]) >= 10 and f["red"] == 0 and svc and established_frac(ex) >= 0.5

    # audit rows: labels.csv if present, else one row per sweep signature from signatures.csv
    rows = []
    lp = os.path.join(D, "labels.csv")
    if os.path.exists(lp):
        for i, r in enumerate(csv.DictReader(open(lp))):
            if r["label"] not in ("0", "1"): continue
            s = sigof(r["signature"])
            if s and len(s) > 1 and s[0] == "CONN" and s[1] == "host-sweep":
                rows.append((i, s[2], int(r["label"]), r["example"]))
    else:
        for r in csv.DictReader(open(os.path.join(D, "signatures.csv"))):
            s = sigof(r["signature"])
            if s and len(s) > 1 and s[0] == "CONN" and s[1] == "host-sweep":
                rows.append((r["signature"], s[2], None, r["example"]))

    scoring = sum(is_scoring(ip, ex) for _, ip, _, ex in rows)
    conflicts = [(rid, ip) for rid, ip, lab, ex in rows if lab == 1 and is_scoring(ip, ex)]
    print(f"{os.path.basename(D.rstrip('/'))}: {len(rows)} host-sweep rows; "
          f"{scoring} meet scoring-benign rule, {len(rows) - scoring} malicious-scan.")
    if any(lab is not None for _, _, lab, _ in rows):
        print(f"  labeled malicious but rule=benign (recommend flip to 0): {len(conflicts)}")
        out = os.path.join(D, "scoring_audit.csv")
        with open(out, "w", newline="") as fo:
            w = csv.writer(fo); w.writerow(["row_id", "src_ip", "gold_label", "teams", "red_ev", "est_frac", "svc_ports", "rule_scoring"])
            for rid, ip, lab, ex in rows:
                f = foot.get(ip, {"teams": set(), "red": 0})
                w.writerow([rid, ip, lab, len(f["teams"]), f["red"], round(established_frac(ex), 2),
                            all(p in SERVICE for p in ports(ex)), is_scoring(ip, ex)])
        print(f"  wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
