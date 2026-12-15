#!/usr/bin/env python3
"""Evaluate S1 — Suricata + ET Open as a second sensor on inv5 (V8-PLAN.md S1), plus R5's deferred Suricata-alone
baseline. Read-only on every input; prints a report (no files are written into any dataset directory).

  --old  the existing inv5 events (presentation dataset, Zeek only)        e.g. datasets/invitationals5/events.jsonl.gz
  --new  the S1 re-ingest's events dir (same production code + Suricata)  e.g. datasets/v8/invitationals5-s1/events
  --ds   the inv5 dataset dir for netmap.json, labels.csv, labels_corrected.json, signatures.csv

Sections
  1  event types old vs new: everything except ALERT / H2 / SMB (Suricata's records) should match -> Suricata is the
     only difference
  2  what Suricata adds: ALERT events by category and by netmap role of the source
  3  scoring-engine rule (scoring_audit.py's test, docs/LABELING.md) on the hand-labelled host-sweep rows, with the
     rule's "red evidence" taken three ways: Zeek only (today), any Suricata alert (what scoring_audit.py does once
     ALERT events exist), attack-category alerts only (netmap.py ATTACK_CATS)
  4  Suricata alone as a triage score on the 199 hand labels, next to the 4B (R5 deferred baseline)
  5  the 4B with Suricata (S1 criterion "no net AUC regression"): the labelled signatures' own verdicts do not change,
     but p_context does (day_classify.py lifts every signature of a source that has >= 5 distinct signatures scored
     >= 0.9). Recomputed as day_classify.py does from the existing signatures, then with the new Suricata
     signatures (scored by the 4B: --llm URL; cached in --verdicts) added.

  ./s1.py --old ... --new ... --ds ... [--llm URL --verdicts FILE]"""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import argparse, collections, csv, glob, gzip, json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from stats_ci import boot_auc_ci, delong
import r5

SURICATA_TYPES = {"ALERT", "H2", "SMB"}
# = netmap.py ATTACK_CATS (netmap.py runs at import)
ATTACK_CATS = {"Web Application Attack", "Attempted Administrator Privilege Gain", "Successful Administrator Privilege Gain",
               "Attempted User Privilege Gain", "Successful User Privilege Gain", "Attempted Information Leak",
               "Information Leak", "A Network Trojan was detected", "Executable code was detected",
               "Detection of a Network Scan", "Attempted Denial of Service", "Large Scale Information Leak",
               "Malware Command and Control Activity Detected", "Exploit Kit Activity Detected"}
# = scoring_audit.py
SERVICE = {"80", "22", "443", "445", "25", "53", "110", "143", "3306", "8080", "3389", "993", "995", "21"}
ZEEK_RED = re.compile(r'user_agent=(gobuster|sqlmap|wpscan|nmap|nikto|hydra)|note=', re.I)  # scoring_audit ATTACK minus category=
ALERT_RE = re.compile(r'suricata="(.*?)" category="(.*?)" severity=(\d+)')


def ip(h):
    return h.rsplit(":", 1)[0] if h and h.count(":") == 1 else h


def read(path):
    fs = sorted(glob.glob(os.path.join(path, "*.jsonl.gz"))) if os.path.isdir(path) else [path]
    for f in fs:
        for l in gzip.open(f, "rt"):
            yield json.loads(l)


def established_frac(ex):  # = scoring_audit.py
    m = re.search(r'states ([^;]+)', ex); tot = ok = 0
    if m:
        for kv in m.group(1).split(','):
            k, _, v = kv.partition(':')
            if v.strip().isdigit():
                n = int(v); tot += n
                if k.strip() in ("SF", "S1", "RSTR", "RSTO"): ok += n
    return ok / tot if tot else 0.0


def svc_only(ex):  # = scoring_audit.py ports() + all-in-SERVICE
    m = re.search(r'top ports ([^;]+)', ex)
    return all(p.split('/')[0] in SERVICE for p in (m.group(1).split(',') if m else []) if p)


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--old", required=True); ap.add_argument("--new", required=True)
    ap.add_argument("--ds", required=True)
    ap.add_argument("--llm", help="qclassd URL(s) to score the new Suricata signatures (section 5)")
    ap.add_argument("--verdicts", help="cache for those verdicts (jsonl); read if present, appended to")
    a = ap.parse_args()
    role = {n[0]: n[1] for n in json.load(open(os.path.join(a.ds, "netmap.json")))["nodes"]}
    hand = r5.load_hand(os.path.dirname(a.ds.rstrip("/")))
    labsigs = {x[0] for x in hand}

    # one pass over each event set
    old_t, new_t = collections.Counter(), collections.Counter()
    sig_src = collections.defaultdict(set)  # labelled signature -> its source hosts (from the old, presentation set)
    hosts_old = collections.defaultdict(set)  # every old signature -> raw src values (day_classify.py's s["hosts"])
    type_old = {}
    for e in read(a.old):
        old_t[e["type"]] += 1
        hosts_old[e["sig"]].add(e.get("src")); type_old[e["sig"]] = e["type"]
        if e["sig"] in labsigs:
            sig_src[e["sig"]].add(ip(e.get("src")))
    sur_hosts, sur_ex = collections.defaultdict(set), {}  # new Suricata signatures -> raw src values, longest example
    sweep_src, teams, red = set(), collections.defaultdict(set), collections.defaultdict(collections.Counter)
    alerts = []  # (src, dst, signature, category, severity)
    for e in read(a.new):
        new_t[e["type"]] += 1
        if e["type"] in SURICATA_TYPES:
            sur_hosts[e["sig"]].add(e.get("src"))
            if len(e["text"]) > len(sur_ex.get(e["sig"], "")):
                sur_ex[e["sig"]] = e["text"]
        s, d = ip(e.get("src")), ip(e.get("dst") or "")
        if e["type"] == "CONN":
            sg = json.loads(e["sig"])
            if len(sg) > 1 and sg[1] == "host-sweep":
                sweep_src.add(s)
        m = re.match(r'10\.100\.(\d+)\.', d or "")
        if m and 101 <= int(m.group(1)) <= 199:
            teams[s].add(int(m.group(1)))
        if e["type"] == "NOTICE" or ZEEK_RED.search(e.get("text", "")):
            red[s]["zeek"] += 1
        if e["type"] == "ALERT":
            am = ALERT_RE.search(e["text"])
            if am:
                alerts.append((s, d, am.group(1), am.group(2), int(am.group(3))))
                red[s]["alert"] += 1
                red[s]["attack"] += am.group(2) in ATTACK_CATS

    print("== 1. event types, old (presentation, Zeek only) vs new (same code + Suricata) ==")
    for t in sorted(set(old_t) | set(new_t), key=lambda t: -(new_t[t] + old_t[t])):
        flag = "  <- Suricata" if t in SURICATA_TYPES else ("" if old_t[t] == new_t[t] else f"  ({new_t[t] - old_t[t]:+,})")
        print(f"  {t:<16}{old_t[t]:>12,}{new_t[t]:>12,}{flag}")
    print(f"  {'total':<16}{sum(old_t.values()):>12,}{sum(new_t.values()):>12,}")

    print(f"\n== 2. what Suricata adds: {len(alerts):,} ALERT events ==")
    cat = collections.Counter(c for *_, c, _ in alerts)
    for c, n in cat.most_common(12):
        print(f"  {n:>8,}  {c}{'  [attack]' if c in ATTACK_CATS else ''}")
    by_role = collections.defaultdict(collections.Counter)
    for s, _, _, c, _ in alerts:
        by_role["attack" if c in ATTACK_CATS else "other"][role.get(s) or "unlisted"] += 1
    for k in ("attack", "other"):
        print(f"  {k}-category alerts by source role: " + ", ".join(f"{r} {n:,}" for r, n in by_role[k].most_common()))
    sigs = collections.Counter((sg, c) for _, _, sg, c, _ in alerts if c in ATTACK_CATS)
    print("  top attack-category signatures:")
    for (sg, c), n in sigs.most_common(10):
        print(f"  {n:>8,}  {sg}  ({c})")

    print("\n== 3. scoring-engine rule on hand-labelled host-sweep rows (corrected labels) ==")
    print("  rule: >= 10 teams, service ports only, >= 50% established, and NO red evidence -> benign scoring engine")
    rows = [(json.loads(s)[2], y, ex) for s, t, ex, y, *_ in hand if s.startswith('["CONN", "host-sweep"')]
    print(f"  {len(rows)} labelled host-sweep rows ({sum(y for _, y, _ in rows)} malicious)")
    print(f"  {'red evidence':<34}{'benign calls':>13}{'precision':>11}{'mal. caught':>13}{'accuracy':>10}")
    for name, keys in (("Zeek only (today)", ("zeek",)), ("+ any Suricata alert", ("zeek", "alert")),
                       ("+ attack-category alerts only", ("zeek", "attack"))):
        ben = [(y, len(teams[s]) >= 10 and not any(red[s][k] for k in keys) and svc_only(ex) and established_frac(ex) >= 0.5)
               for s, y, ex in rows]
        nb = sum(b for _, b in ben); tn = sum(b and not y for y, b in ben)
        mal = sum(y for y, _ in ben); caught = sum(y and not b for y, b in ben)
        acc = sum((not b) == bool(y) for y, b in ben) / max(1, len(ben))
        print(f"  {name:<34}{nb:>13}{(tn / nb if nb else float('nan')):>11.0%}{f'{caught}/{mal}':>13}{acc:>10.0%}")

    print("\n== 4. Suricata alone as a triage score, 199 hand labels (R5 deferred baseline) ==")
    print("  score of a signature = strongest alert raised BY any of its source hosts that day (severity 1 -> 1.0,"
          "\n  2 -> 0.67, 3 -> 0.33, none -> 0); 'attack' = attack-category alerts only")
    best = {k: collections.defaultdict(float) for k in ("any", "attack")}
    for s, _, _, c, sev in alerts:
        v = (4 - min(sev, 3)) / 3
        best["any"][s] = max(best["any"][s], v)
        if c in ATTACK_CATS:
            best["attack"][s] = max(best["attack"][s], v)
    y = [x[3] for x in hand]; w = [x[6] for x in hand]; p4 = [x[4] for x in hand]
    scores = {"4B (cold)": p4}
    for k in ("any", "attack"):
        scores[f"Suricata, {k} alerts"] = [max((best[k][h] for h in sig_src.get(x[0], ())), default=0.0) for x in hand]
    scores["max(4B, Suricata attack)"] = [max(p, q) for p, q in zip(p4, scores["Suricata, attack alerts"])]
    print(f"  {'':<30}{'sample AUC':<24}{'whole-day AUC':<24}{'flagged':>8}  DeLong vs 4B (sample)")
    for name, sc in scores.items():
        dl = "" if name.startswith("4B") else "%+.3f, p=%.3g" % ((lambda d: (d[0] - d[1], d[3]))(delong(y, sc, p4)))
        print(f"  {name:<30}{r5.ci(y, sc):<24}{r5.wci(y, sc, w):<24}{sum(v > 0 for v in sc):>8}  {dl}")
    section5(a, hand, hosts_old, type_old, sur_hosts, sur_ex)




def context(verdict, hosts, types, weight=0.9, src_min=5):
    """day_classify.py's p_context per signature: max(p, weight * max p of a source with >= src_min distinct
    signatures scored >= 0.9, WEIRD excluded)."""
    hi = collections.defaultdict(list)
    for k, h in hosts.items():
        if verdict.get(k, 0) >= 0.9 and types.get(k) != "WEIRD":
            for x in h:
                hi[x].append(verdict[k])
    smax = {x: max(v) for x, v in hi.items() if len(v) >= src_min}
    return lambda k: max(verdict.get(k) or 0, weight * max((smax.get(x, 0) for x in hosts.get(k, ())), default=0))


def section5(a, hand, hosts_old, type_old, sur_hosts, sur_ex):
    print("\n== 5. the 4B's p_context with Suricata signatures added (S1: no net AUC regression) ==")
    sigrows = list(csv.DictReader(open(os.path.join(a.ds, "signatures.csv"))))
    verdict = {r["signature"]: float(r["p_malicious"]) for r in sigrows if r["p_malicious"]}
    stored = {r["signature"]: float(r["p_context"]) for r in sigrows if r["p_context"]}
    sv = {}
    if a.verdicts and os.path.exists(a.verdicts):
        sv = {json.loads(l)["sig"]: json.loads(l)["p"] for l in open(a.verdicts)}
    need = [k for k in sur_ex if k not in sv]
    if need and a.llm:
        from plant import QUESTION, score  # day_classify.py's request (default question, menu D)
        sc = score([sur_ex[k] for k in need], a.llm)
        with open(a.verdicts, "a") as f:
            for k in need:
                sv[k] = sc.get(sur_ex[k]); f.write(json.dumps({"sig": k, "p": sv[k]}) + "\n")
    missing = [k for k in sur_ex if sv.get(k) is None]
    print(f"  {len(sur_ex)} Suricata signatures; 4B verdicts for {len(sur_ex) - len(missing)}"
          + (f" ({len(missing)} unscored -- pass --llm)" if missing else ""))
    if sv:
        hi = sorted(((p, k) for k, p in sv.items() if p is not None), reverse=True)
        print(f"  4B >= 0.9 on {sum(p >= 0.9 for p, _ in hi)} of them; >= 0.5 on {sum(p >= 0.5 for p, _ in hi)}")
    ctx_old = context(verdict, hosts_old, type_old)
    y = [x[3] for x in hand]; w = [x[6] for x in hand]
    c_old = [ctx_old(x[0]) for x in hand]
    match = sum(abs(c - stored.get(x[0], -1)) < 1e-3 for c, x in zip(c_old, hand))
    print(f"  check: recomputed p_context matches the stored value on {match}/{len(hand)} labelled signatures")
    h2 = dict(hosts_old); h2.update(sur_hosts)
    t2 = dict(type_old); t2.update({k: json.loads(k)[0] for k in sur_hosts})
    v2 = dict(verdict); v2.update({k: p for k, p in sv.items() if p is not None})
    c_new = [context(v2, h2, t2)(x[0]) for x in hand]
    print(f"  {'':<34}{'sample AUC':<24}{'whole-day AUC':<24}")
    for name, sc in (("4B p_malicious (unchanged)", [x[4] for x in hand]), ("4B p_context, Zeek only", c_old),
                     ("4B p_context, + Suricata", c_new)):
        print(f"  {name:<34}{r5.ci(y, sc):<24}{r5.wci(y, sc, w):<24}")
    d = delong(y, c_new, c_old)
    print(f"  p_context + Suricata vs Zeek only: {d[0] - d[1]:+.3f} AUC, DeLong p={d[3]:.3g}; "
          f"{sum(abs(p - q) > 1e-9 for p, q in zip(c_new, c_old))} of {len(hand)} labelled scores changed")


if __name__ == "__main__":
    sys.exit(main())
