#!/usr/bin/env python3
"""Second hand-labelled event (docs/LABEL2-PREREG.md): build a blind labelling sample + a local labelling page.

  ./label_build.py build [--event invitationals4] [-n 200]   # -> datasets/v8/label_<event>/{sample.json,labeler.html}
  ./label_build.py import CSV [--event invitationals4]       # the page's exported CSV -> datasets/<event>/labels.csv

Design = label.py's inv5 sample: 20 per (HTTP or not) x 4B score band, seeded; scores HIDDEN from the labeller.
inv5 banded on p_context, which the other events lack: here the band is the 4B verdict (verdicts_4b.jsonl).
Each row shows the event text plus prompt-free facts about its hosts (flow profile: teams, ports, established /
failed share; attack-tool UAs / alerts) — what docs/LABELING.md's scoring-engine rule needs. Nothing leaves the laptop:
the page is opened from disk and exports a CSV."""
import argparse, collections, csv, ipaddress, json, os, random, re, sys
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BANDS = [0, 0.3, 0.5, 0.7, 0.9, 1.01]


def ends(text):  # = label.py
    m = re.match(r"\S+ (\S+?)(?::\d+)?(?: -> (\S+?)(?::\d+)?)? ", text)
    return (m[1], m[2]) if m else (None, None)


ASN = None  # (starts, ends, owners) from iptoasn.com's ip2asn-v4.tsv.gz (downloaded 2026-11-16; offline lookup)
CDN = ("AKAMAI", "CLOUDFLARE", "FASTLY", "AMAZON", "EDGECAST", "LIMELIGHT", "MICROSOFT-CORP-MSN-AS-BLOCK", "STACKPATH")
BRAND = {"google": ("google", "gstatic", "googleusercontent", "googleapis", "youtube", "ggpht", "gvt1", "gvt2",
                    "googlevideo", "doubleclick", "googlesyndication"),
         "microsoft": ("microsoft", "windowsupdate", "msftconnecttest", "msftncsi", "live", "office", "office365", "bing",
                       "msn", "msedge", "azure", "windows", "skype", "xboxlive", "sharepoint", "onedrive", "outlook"),
         "apple": ("apple", "icloud", "mzstatic"), "amazon": ("amazon", "amazonaws", "cloudfront"),
         "cloudflare": ("cloudflare",), "mozilla": ("mozilla", "firefox"), "canonical": ("ubuntu", "canonical"),
         "facebook": ("facebook", "fbcdn", "instagram", "whatsapp"), "akamai": ("akamai", "akamaiedge", "akamaized")}


def owner(ip):
    global ASN
    import bisect, gzip
    if ASN is None:
        ASN = ([], [], [])
        for l in gzip.open(os.path.join(HERE, "datasets", "reference", "ip2asn-v4.tsv.gz"), "rt"):
            a, b, asn, cc, name = l.rstrip("\n").split("\t")
            if asn != "0":
                ASN[0].append(int(ipaddress.ip_address(a))); ASN[1].append(int(ipaddress.ip_address(b)))
                ASN[2].append(f"AS{asn} {name} ({cc})")
    n = int(ipaddress.ip_address(ip)); k = bisect.bisect_right(ASN[0], n) - 1
    return ASN[2][k] if k >= 0 and n <= ASN[1][k] else "unknown (not in the routing table)"


def name_vs_owner(text, dst):
    """Does the server name in the event (TLS SNI / HTTP host / DNS query) belong to whoever owns the destination IP?"""
    if not dst or "owner" not in dst:
        return None
    m = re.search(r"server_name=(\S+)", text) or re.search(r"^HTTP \S+ -> \S+ \S+ ([a-z0-9.-]+\.[a-z]{2,})/", text, re.I)
    if not m:
        return None
    name = m[1].lower().rstrip("."); own = dst["owner"].upper()
    labels = set(name.split("."))
    brand = next((b for b, keys in BRAND.items() if labels & set(keys)), None)
    if brand and brand.upper() in own:
        return ("ben", f"the server name {name} is {brand.title()}'s, and the IP really is {brand.title()}'s network "
                       f"({dst['owner']}) — name and address agree")
    if any(c in own for c in CDN):
        return ("info", f"{name} is served from a big CDN ({dst['owner']}); CDNs host thousands of sites, so the IP "
                        f"can't confirm who this is")
    if brand:
        return ("info", f"the name says {brand.title()} ({name}) but the IP belongs to {dst['owner']} — doesn't match; "
                        f"look closer")
    return ("info", f"{name} is hosted at {dst['owner']}")


def host_facts(h, prof, cf):
    if not h:
        return None
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return {"ip": h, "where": "not an IP"}
    m = re.match(r"10\.100\.(\d+)\.", h)  # netmap's team_net is 10.100.0.0/16 (inv4: 46 team /24s, 100-207)
    where = (f"team network 10.100.{m[1]}.x" if m else
             "multicast/broadcast" if ip.is_multicast else "link-local" if ip.is_link_local else
             "private, outside team networks" if ip.is_private else "public internet")
    f = {"ip": h, "where": where}
    if where == "public internet":
        f["owner"] = owner(h)
    p = prof.get(h)
    if p:
        f.update({k: p[k] for k in ("flows", "dsts", "teams", "ports", "est_frac", "fail_frac", "beacon_series",
                                     "egress_MB", "ingress_MB")})
    c = cf.get(h)
    if c:
        f.update({"attack_tool_UAs": c[0], "alerts_notices": c[1], "odd_DNS": c[2]})
    return f


POS_TXT = [(r"user_agent=\S*(gobuster|sqlmap|WPScan|Nmap|Nikto|hydra)", "the event itself carries an attack-tool user agent"),
           (r"note=(HTTP::SQL_Injection_Attacker|SSH::Password_Guessing|Scan::)", "Zeek raised an attack notice on this event"),
           (r"query=nmap|client=SSH-\d\.\d+-Nmap|cookie=nmap", "nmap probe string in the event"),
           (r"(UNION\+?.{0,5}SELECT|/etc/passwd|xp_cmdshell|\.\./\.\./|<script>|cmd=|exec\?)", "exploit-looking payload in the URL"),
           (r"x-dosexec|application/x-executable", "an executable file was transferred")]
NEG_TXT = [(r"user_agent=(Debian APT-HTTP|Windows-Update-Agent|Microsoft BITS|Microsoft-Delivery-Optimization|Microsoft-CryptoAPI)",
            "OS / certificate update user agent"),
           (r"(query|server_name)=\S*\b(microsoft|windowsupdate|ubuntu|debian|mozilla|google|gstatic|apple|office|live|bing|"
            r"msftconnecttest|digicert|github|cloudflare|akamai|amazonaws)\.(com|org|net|io)\b", "big-vendor domain (DNS/TLS)"),
           (r"-> (224\.0\.0\.251|ff02::fb|ff02::1:3|224\.0\.0\.252)", "mDNS / LLMNR multicast (normal LAN chatter)")]


def hints(text, src, dst):
    """Fact-based cues for the labeller ("mal" leans attack, "ben" leans benign, "info" = context). No model output."""
    h = []
    for rx, msg in POS_TXT:
        if re.search(rx, text, re.I):
            h.append(("mal", msg))
    for rx, msg in NEG_TXT:
        if re.search(rx, text):
            h.append(("ben", msg))
    s = src or {}
    if s.get("attack_tool_UAs"):
        h.append(("mal", f"the source used attack-tool user agents elsewhere today ({s['attack_tool_UAs']} kinds)"))
    if s.get("alerts_notices"):
        h.append(("info", f"the source triggered {s['alerts_notices']} alerts/notices today — not proof by itself: "
                          "the scoring engine and busy servers trip some scan rules"))
    outside = s.get("where", "").startswith(("private, outside", "public"))
    if outside and s.get("teams", 0) >= 10 and s.get("est_frac", 0) >= 0.5 and not s.get("attack_tool_UAs"):
        h.append(("ben", f"matches the SCORING-ENGINE pattern: outside the team networks, reaches {s['teams']} teams, "
                         f"{s['est_frac']:.0%} of connections complete, no attack tools (check: ports are normal services)"))
    if s.get("fail_frac", 0) >= 0.5 and (s.get("ports", 0) >= 100 or s.get("dsts", 0) >= 50):
        h.append(("mal", f"the source's connections mostly FAIL ({s['fail_frac']:.0%}) across {s.get('dsts')} hosts / "
                         f"{s.get('ports')} ports — scan-like"))
    if s.get("ports", 0) >= 1000:
        h.append(("mal", f"the source touched {s['ports']} distinct ports — port scanning"))
    if s.get("where", "").startswith("team") and (dst or {}).get("where", "").startswith(("private, outside", "public")):
        h.append(("info", "a team host talking out: usually normal (updates, browsing), but a compromised box calling "
                          "C2 looks like this too — look for regular repeats or odd destinations"))
    nv = name_vs_owner(text, dst)
    if nv:
        h.append(nv)
    if not h:
        h.append(("info", "no clear cue either way — fine to press U"))
    return [{"kind": k, "text": t} for k, t in h]


def build(base, event, n, seed=1):
    csv.field_size_limit(10 ** 9)
    v = {json.loads(l)["sig"]: json.loads(l)["p"] for l in open(os.path.join(base, event, "verdicts_4b.jsonl"))}
    rows = list(csv.DictReader(open(os.path.join(base, event, "signatures.csv"))))
    band = lambda r: (r["type"] == "HTTP", next(i for i in range(len(BANDS) - 1) if (v.get(r["signature"]) or 0) < BANDS[i + 1]))
    by = collections.defaultdict(list)
    for r in rows:
        by[band(r)].append(r)
    rnd = random.Random(seed); per = n // len(by); sample = []
    for k in sorted(by):
        for r in rnd.sample(by[k], min(per, len(by[k]))):
            sample.append((r, len(by[k]) / min(per, len(by[k]))))
    rnd.shuffle(sample)  # labeller sees strata mixed, not sorted by score
    prof = {json.loads(l)["src"]: json.loads(l) for l in open(os.path.join(base, event, "flow_profiles.jsonl"))}
    cf = json.load(open(os.path.join(base, "v8", event, "content_flags.json")))
    items = []
    for i, (r, w) in enumerate(sample):
        s, d = ends(r["example"])
        items.append({"i": i, "type": r["type"], "events": r["events"], "source_hosts": r["source_hosts"],
                      "first_seen": r["first_seen"][11:19], "last_seen": r["last_seen"][11:19], "example": r["example"],
                      "src": host_facts(s, prof, cf), "dst": host_facts(d, prof, cf)})
        items[-1]["hints"] = hints(r["example"], items[-1]["src"], items[-1]["dst"])
    out = os.path.join(base, "v8", f"label_{event}"); os.makedirs(out, exist_ok=True)
    key = [{"i": i, "signature": r["signature"], "weight": w, "band": list(band(r))} for i, (r, w) in enumerate(sample)]
    json.dump(key, open(os.path.join(out, "key.json"), "w"))  # signature + stratum: NOT shown in the page
    page = open(os.path.join(HERE, "labeler_template.html")).read()
    rule = open(os.path.join(HERE, "docs", "LABELING.md")).read().split("## The rule")[1].split("## Re-audit")[0]
    page = page.replace("__EVENT__", event).replace("/*__DATA__*/[]", json.dumps(items)).replace("/*__RULE__*/\"\"", json.dumps(rule.strip()))
    open(os.path.join(out, "labeler.html"), "w").write(page)
    print(f"{len(items)} items in {len(by)} strata -> {out}/labeler.html (open in Firefox)")


def do_import(base, event, path):
    key = {k["i"]: k for k in json.load(open(os.path.join(base, "v8", f"label_{event}", "key.json")))}
    out = os.path.join(base, event, "labels.csv")
    rows = list(csv.DictReader(open(path)))
    with open(out, "w", newline="") as f:
        w = csv.writer(f); w.writerow(["label", "confidence", "note", "type", "example", "signature", "weight", "http", "band"])
        for r in rows:
            k = key[int(r["i"])]
            w.writerow([r["label"], r.get("confidence", ""), r.get("note", ""), r["type"], r["example"], k["signature"],
                        k["weight"], k["band"][0], k["band"][1]])
    c = collections.Counter(r["label"] or "skip" for r in rows)
    print(f"{len(rows)} rows -> {out}: {dict(c)}")


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("mode", choices=["build", "import"]); ap.add_argument("csv", nargs="?")
    ap.add_argument("--event", default="invitationals4"); ap.add_argument("-n", type=int, default=200)
    ap.add_argument("--base", default=os.path.join(HERE, "datasets"))
    a = ap.parse_args()
    return build(a.base, a.event, a.n) if a.mode == "build" else do_import(a.base, a.event, a.csv)


if __name__ == "__main__":
    sys.exit(main())
