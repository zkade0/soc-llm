#!/usr/bin/env python3
"""Hand-label a sample of signatures, then measure the classifier against the labels.
  label.py sample datasets/invitationals5 [-n 200]   -> datasets/invitationals5/labels.csv (scores hidden)
  (fill the label column: 1 = attacker/malicious, 0 = benign, blank = unsure/skip)
  label.py hosts datasets/invitationals5             -> hosts.csv: the non-team hosts in the sample + a digest of each
  (fill role: red / scoring / team / internet / infra; a row needs only its hosts' roles, not its own label)
  label.py score datasets/invitationals5             -> precision/recall per threshold, for p_malicious and p_context
Label precedence in score: your label > host roles (1 if src or dst is red, 0 if both are known non-red) > gpt-oss
(oss_label.py; a gpt-oss row counts as yours once you add "checked" to its note).
Sampling is stratified by HTTP/other x p_context band (equal count per stratum) so rare low/mid scores get labelled too; score
re-weights each band by its real size, so the numbers describe the whole day, not the sample."""
import argparse, collections, csv, gzip, ipaddress, json, os, random, re

BANDS = [0, 0.3, 0.5, 0.7, 0.9, 1.01]
# stratum = (HTTP or not, score band): HTTP is 92% of signatures (mostly gobuster); the rest is where the model is weak
band = lambda r: (r["type"] == "HTTP", next(i for i in range(len(BANDS) - 1) if float(r["p_context"]) < BANDS[i + 1]))
a = argparse.ArgumentParser()
a.add_argument("mode", choices=["sample", "hosts", "score"])
a.add_argument("dataset")
a.add_argument("-n", type=int, default=200)
a.add_argument("--seed", type=int, default=1)
args = a.parse_args()
rows = {r["signature"]: r for r in csv.DictReader(open(os.path.join(args.dataset, "signatures.csv")))}
by_band = collections.defaultdict(list)
for r in rows.values():
    by_band[band(r)].append(r)
lp, hp = os.path.join(args.dataset, "labels.csv"), os.path.join(args.dataset, "hosts.csv")


def ends(text):  # (src, dst) from "TYPE src[:port] -> dst[:port] ..." or "CONN-SUMMARY src made ..."
    m = re.match(r"\S+ (\S+?)(?::\d+)?(?: -> (\S+?)(?::\d+)?)? ", text)
    return m[1], m[2]


def default_role(h):
    """Roles that don't need a human: team networks, LAN/link-local/multicast, the public internet."""
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return "unknown"
    if ip.is_multicast or ip.is_link_local or str(ip).startswith(("192.168.", "10.100.")) or ip.is_unspecified:
        return "team"
    return "internet" if ip.is_global else None  # other private 10.x: red team, scoring engine, infra: ask


def roles():
    r = {}
    if os.path.exists(hp):
        r = {x["host"]: x["role"].strip().lower() for x in csv.DictReader(open(hp)) if x["role"].strip()}
    return lambda h: r.get(h) or default_role(h)

if args.mode == "sample":
    if os.path.exists(lp):
        raise SystemExit(f"{lp} exists; not overwriting your labels")
    random.seed(args.seed)
    pick = [r for b in sorted(by_band) for r in random.sample(by_band[b], min(len(by_band[b]), args.n // (2 * (len(BANDS) - 1))))]
    random.shuffle(pick)  # so bands (and therefore scores) can't be guessed from the order
    with open(lp, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["label", "note", "type", "events", "source_hosts", "example", "signature"])
        for r in pick:
            w.writerow(["", "", r["type"], r["events"], r["source_hosts"], r["example"], r["signature"]])
    print(f"wrote {len(pick)} rows to {lp}")
elif args.mode == "hosts":
    if os.path.exists(hp):
        raise SystemExit(f"{hp} exists; not overwriting your roles")
    want = collections.Counter(h for r in csv.DictReader(open(lp)) for h in ends(r["example"]) if h and default_role(h) is None)
    for r in rows.values():  # + every host the source-context score flagged
        if float(r["p_malicious"]) < 0.5 <= float(r["p_context"]):
            h = ends(r["example"])[0]
            if default_role(h) is None:
                want[h] += 0
    D = {h: {"n": 0, "as_dst": 0, "types": collections.Counter(), "peers": set(), "teams": set(), "ua": collections.Counter(),
             "ports": collections.Counter(), "first": None, "last": None, "ex": {}} for h in want}
    for l in gzip.open(os.path.join(args.dataset, "events.jsonl.gz"), "rt"):
        e = json.loads(l)
        if e["dst"] in D:
            D[e["dst"]]["as_dst"] += 1; D[e["dst"]]["peers"].add(e["src"])
        d = D.get(e["src"])
        if not d:
            continue
        d["n"] += 1; d["types"][e["type"]] += 1; d["peers"].add(e["dst"])
        if m := re.match(r"10\.100\.(\d+)\.", e["dst"] or ""): d["teams"].add(m[1])
        if m := re.search(r"user_agent=(.{1,40})", e["text"]): d["ua"][m[1].split(" request_body")[0]] += 1
        if m := re.search(r"top ports (\S+)", e["text"]): d["ports"].update(m[1].rstrip(";").split(","))
        d["first"] = d["first"] or e["time"][11:19]; d["last"] = e["time"][11:19]
        if len(d["ex"]) < 4: d["ex"].setdefault(e["type"], e["text"][:160])
    with open(hp, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["role", "note", "host", "rows_in_sample", "events_sent", "events_received", "team_networks_touched",
                    "active_utc", "event_types", "top_ports", "user_agents", "examples"])
        for h, n in sorted(want.items(), key=lambda kv: -D[kv[0]]["n"]):
            d = D[h]
            w.writerow(["", "", h, n, d["n"], d["as_dst"], len(d["teams"]), f"{d['first']}-{d['last']}",
                        dict(d["types"].most_common(5)), [p for p, _ in d["ports"].most_common(6)],
                        [u for u, _ in d["ua"].most_common(3)], " || ".join(d["ex"].values())])
    print(f"wrote {len(want)} hosts to {hp} (team networks, LAN, multicast and public IPs default automatically)")
else:
    role = roles()
    lab, src_n = [], collections.Counter()
    for r in csv.DictReader(open(lp)):
        gpt = r["note"].startswith("gpt-oss:") and "checked" not in r["note"].lower()
        a_, b_ = ends(r["example"]); ra, rb = role(a_), role(b_) if b_ else "team"
        by_role = 1 if "red" in (ra, rb) else 0 if None not in (ra, rb) and "unknown" not in (ra, rb) else None
        if r["label"].strip() in ("0", "1") and not gpt:
            y, how = int(r["label"]), "you"
        elif by_role is not None:
            y, how = by_role, "host roles"
        elif r["label"].strip() in ("0", "1"):
            y, how = int(r["label"]), "gpt-oss"
        else:
            continue
        lab.append((rows[r["signature"]], y)); src_n[how] += 1
    print("labels from: " + ", ".join(f"{k} {v}" for k, v in src_n.items()))
    n_lab = collections.Counter(band(r) for r, _ in lab)
    wt = lambda r: len(by_band[band(r)]) / n_lab[band(r)]  # inverse sampling rate
    pos = sum(wt(r) for r, y in lab if y)
    print(f"{len(lab)} labelled ({sum(y for _, y in lab)} malicious); est. {pos / sum(wt(r) for r, _ in lab):.0%} of "
          f"all {len(rows)} signatures are malicious\n")
    for col in ("p_malicious", "p_context"):
        print(f"{col:12} threshold  precision  recall   flagged")
        for t in (0.3, 0.5, 0.7, 0.9):
            fl = [(r, y) for r, y in lab if float(r[col]) >= t]
            tp = sum(wt(r) for r, y in fl if y)
            print(f"{'':12} >= {t:<7}{tp / (sum(wt(r) for r, _ in fl) or 1):9.0%}{tp / (pos or 1):8.0%}{sum(wt(r) for r, _ in fl):10.0f}")
        miss = [r for r, y in lab if y and float(r[col]) < 0.5]
        print(f"{'':12} missed at 0.5: " + "; ".join(r["example"][:80] for r in miss[:5]) + "\n")
