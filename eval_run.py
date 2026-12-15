#!/usr/bin/env python3
"""Score whole-day datasets with the measures pre-registered in docs/SENSORS-CONTEXT-PLAN.md.
  eval_run.py datasets/invitationals5-b60 datasets/invitationals5-v3 datasets/invitationals5-v4
1 silver macro-AUC (bakeoff.py rules, all matching signatures, 5 groups)   2 benign false-positive proxies (share >= 0.5)
3 watch list (mean p)   4 detector coverage: events sharing (src, dst, window) with an attack-class Suricata alert, share
>= 0.5 (circular for context runs)   5 what the LLM adds: events >= 0.9 with no alert/notice on (src, dst, window)
6 cost (signatures)."""
import collections, csv, gzip, json, os, re, sys

argv = sys.argv[1:]
POS = {"attack tool UA": r"user_agent=(gobuster|sqlmap|WPScan|Mozilla/5\.0 \(compatible; Nmap|Nikto|hydra)",
       "zeek detection": r"note=(HTTP::SQL_Injection_Attacker|SSH::Password_Guessing)",
       "nmap probe": r"query=nmap|client=SSH-\d\.\d+-Nmap|cookie=nmap",
       "beacon to 10.193.202.204": r"-> 10\.193\.202\.204:80 expected=HTTP",
       "exe from 10.234.234.234": r"^FILE 10\.234\.234\.234 .*x-dosexec"}
NEG = {"OS update": r"user_agent=(Debian APT-HTTP|Windows-Update-Agent|Microsoft BITS|Microsoft-Delivery-Optimization)",
       "big-vendor DNS/TLS": r"(query|server_name)=\S*\b(microsoft|windowsupdate|ubuntu|debian|mozilla|google|gstatic|"
                             r"apple|office|live|bing|msftconnecttest|digicert|github|cloudflare)\.(com|org|net|io)\b",
       "mDNS/LLMNR": r"-> (224\.0\.0\.251|ff02::fb|ff02::1:3)"}
GROUP = {"attack tool UA": "attack-UA", "OS update": "benign-OS-update", "big-vendor DNS/TLS": "benign-vendor", "mDNS/LLMNR": "benign-mDNS"}
ADTECH = r"(query|server_name)=\S*(adform|adnxs|doubleclick|dotomi|mfadsrvr|pubmatic|rubicon|criteo|taboola|outbrain|admaster|adsystem)"
WATCH = {"SSH login from 10.198.226.77": r"^SSH 10\.198\.226\.77:\d+ .*auth_success=True",
         "beacon to 10.193.202.204": r"-> 10\.193\.202\.204:80 expected=HTTP",
         "team box -> pastebin.com": r"server_name=pastebin\.com",
         "exe pushed by 10.234.234.234": r"^FILE 10\.234\.234\.234 .*x-dosexec",
         "WordPress ip-api.com (benign?)": r"GET ip-api\.com/json/",
         "HTTP POST to 10.213.37.x:443 (C2?)": r"-> 10\.213\.37\.\d+:443 (POST|.*port 443 \(POST\))",
         "ATTACK_RESPONSE alerts": r"^ALERT .*ATTACK_RESPONSE"}
INFO = {"Not Suspicious Traffic", "Misc activity", "Generic Protocol Command Decode", "Device Retrieving External IP Address Detected",
        "Unknown Traffic"}


def auc(pos, neg):
    allv = sorted([(v, 1) for v in pos] + [(v, 0) for v in neg]); rs, i = 0.0, 0
    while i < len(allv):
        j = i
        while j < len(allv) and allv[j][0] == allv[i][0]:
            j += 1
        rs += (i + j + 1) / 2 * sum(t for _, t in allv[i:j]); i = j
    return (rs - len(pos) * (len(pos) + 1) / 2) / (len(pos) * len(neg)) if pos and neg else float("nan")


def score(ds):
    rows = list(csv.DictReader(open(os.path.join(ds, "signatures.csv"))))
    p = lambda r: float(r["p_malicious"] or 0)
    ex = lambda r: r["example"].split(" || day context:")[0]  # silver rules look at the event, not the context line
    lab = {}
    for y, rules in ((1, POS), (0, NEG)):
        for name, rx in rules.items():
            for r in rows:
                if re.search(rx, ex(r)):
                    lab[r["signature"]] = (y, GROUP.get(name, "attack-other" if y else name))
    by = collections.defaultdict(list)
    for r in rows:
        if r["signature"] in lab:
            by[lab[r["signature"]][1]].append(p(r))
    att = [v for g, vs in by.items() if g.startswith("attack") for v in vs]; ben = [v for g, vs in by.items() if not g.startswith("attack") for v in vs]
    ga = {g: auc(vs, ben) if g.startswith("attack") else auc(att, vs) for g, vs in by.items()}
    out = {"signatures": len(rows), "macro-AUC": sum(ga.values()) / len(ga), **{f"AUC {g}": v for g, v in sorted(ga.items())}}
    for name, rx in list(NEG.items()) + [("ad-tech DNS/TLS", ADTECH)]:
        m = [p(r) for r in rows if re.search(rx, ex(r))]
        out[f"FP {name} (>=.5)"] = sum(v >= .5 for v in m) / len(m) if m else float("nan")
    for name, rx in WATCH.items():
        m = [p(r) for r in rows if re.search(rx, ex(r))]
        out[f"watch {name}"] = (sum(m) / len(m), len(m)) if m else (float("nan"), 0)
    # event level: detector coverage and what the LLM adds
    keys, evs = set(), []
    for l in gzip.open(os.path.join(ds, "events.jsonl.gz"), "rt"):
        e = json.loads(l)
        k = (e["src"], e["dst"], e["window_start"])
        if e["type"] == "ALERT":
            cat = e["text"].split('category="', 1)[1].split('"', 1)[0]
            if cat not in INFO:
                keys.add(k)
        elif e["type"] == "NOTICE":
            keys.add(k)
        else:
            evs.append((k, e["p_malicious"] or 0, e["type"]))
    cov = [pm for k, pm, _ in evs if k in keys]
    out["detector coverage (>=.5)"] = (sum(v >= .5 for v in cov) / len(cov), len(cov)) if cov else (float("nan"), 0)
    adds = collections.Counter(t for k, pm, t in evs if pm >= .9 and k not in keys)
    out["LLM-only >=.9 events"] = (sum(adds.values()), dict(adds.most_common(5)))
    return out


res = {os.path.basename(d.rstrip("/")): score(d) for d in argv}
names = list(res)
print(f"{'measure':40}" + "".join(f"{n[-22:]:>24}" for n in names))
adds = {n: res[n].pop("LLM-only >=.9 events") for n in names}
for k in res[names[0]]:
    cells = []
    for n in names:
        v = res[n].get(k)
        cells.append(f"{v[0]:.3f} (n={v[1]})" if isinstance(v, tuple) and isinstance(v[1], int) else
                     f"{v[0]} {v[1]}"[:22] if isinstance(v, tuple) else f"{v:.4f}" if isinstance(v, float) else str(v))
    print(f"{k[:40]:40}" + "".join(f"{c:>24}" for c in cells))
print("\nLLM-only events >= 0.9 (no attack-class alert or Zeek notice on the same src, dst, window):")
for n in names:
    print(f"  {n}: {adds[n][0]:,} events; top types {adds[n][1]}")
