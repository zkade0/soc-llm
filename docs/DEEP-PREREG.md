# DEEP — pre-registration: deep pcap facts (S3 JA4, S4 YARA, S5 inventory, TCP/IP fingerprints, S6) and A6
(written 2026-11-16, after the sensing results below and before any A6 model score)

Kaden's plan (2026-11-16): inv5 deep packet work (TCP/IP + JA4 fingerprints), V8-PLAN S3 / S4 / S5 / S6, then feed
the results and the AD detections to the model as verified facts (the A5 line) and re-measure.

## Sensing (V8-PLAN criteria; measured before this file — reported as such)
One new Zeek pass over inv5's 665 captures on the three Macs (`deep/deep.sh`: ingest.zeek + `deep/tcpfp.zeek` +
FoxIO JA4+ scripts), scanned per Mac (`deep_scan.py`), merged by `deep_report.py`. S6 over all six events' existing
Zeek logs (`s6_scan.py` per Mac, `s6.py`).
- **S3 JA4** — criterion "SSH/TLS events carry a fingerprint; >= 1 red tool identifiable by JA4 across >= 2
  events". Fingerprints: yes. Tool identification: yes on inv5 (two TLS client fingerprints seen only toward the C2
  10.213.37.35, from 53 + 23 Linux team hosts — the imix Linux implant, which TLS hid from hashing). **Across >= 2
  events: cannot be tested** — only inv5's pcaps still exist and the first ingest had no JA4. Partly met.
- **S4 YARA** — criterion ">= 1 dropped binary/webshell in inv5/inv6 flags": met (269 files extracted, 18 transfers /
  5 distinct files hit: mimikatz, imix x2 (one truncated), two Linux shell scripts with reverse-shell / persistence
  rules). 751 rule files (signature-base + `yara/ccdc_c2.yar`).
- **S5 inventory** — asset table produced (software.log: team server versions, attacker client tools — OpenSSH,
  Nmap, Go, paramiko; known_services: 265 team hosts). netmap role accuracy not re-measured.
- **TCP/IP OS** (not in V8-PLAN; Kaden's "100 % sure what each box is"): 276 team hosts typed; agrees with
  host_os.py on 222 / 262 (85 %); 14 hosts host_os left unknown now typed. The 40 disagreements are two host roles:
  `.98` (banners -> Windows because it serves NTLM; stack -> Linux: Ubuntu running Samba AD, domain COWBUNTU) and
  `.17` (banners -> Linux from Ubuntu lookups; stack -> Windows TTL 128: the Windows box that received mimikatz).
- **S6** — criterion "new features add discriminative power on the inv5 set". **Evaluated before this file was
  written** (design in `s6.py --eval`'s docstring: 106 hand-labelled inv5 sources, 19 malicious, leave-one-out
  logistic regression, DeLong): flow profile 0.675, + S6 0.644 (p = 0.42). **Not met.** Single features: active_hours
  0.69, beacon_regularity 0.61; DNS entropy 0.30 (inverted: red barely uses DNS, CDN names look random).

## A6 — deep facts to the 4B (pre-registered here)
**Arms** (Qwen3.5-4B, qclassd one-token, menu D, production question, all three re-scored in the same run):
**A** plain; **FH** = A5's best facts arm (facts + direction + host type), texts byte-identical to A5's;
**FX** = FH + one "[deep facts]" line per defended/attacking end: TCP/IP stack OS (and whether it disagrees with the
banners), the main TLS client fingerprint's spread (named app if FoxIO's table knows it; how many hosts use it and
how many destinations it goes to), YARA hits on files it sent / received, server software versions, AD actions it
performed (DCSync / ZeroLogon / netlogon brute force against N domain controllers, ad_detect), and S6 behaviour (hours
active, beacon period + regularity when >= 0.8, share of TLS with no server name). Observations only: no attacker
list, no rule verdict, no "red-only" tag.

**Primary.** inv5's 199 hand labels: FX − FH sample AUC, paired DeLong; supported if FX > FH with p < 0.05.
**Secondary.** FX − A; non-HTTP subset; coverage (how many labels get a deep line); per-fact ablation is not run.

**Known before writing.** A5: FH − A was not significant on inv5 (see A5-RESULTS). The S6 features carried little
signal on inv5's sources. The JA4 / YARA / AD facts mark red's tools and actions; whether the 199 hand-labelled events
touch those hosts is not yet counted. No A6 score exists.

## A6b — amendment (2026-11-16, before any A6b score): the non-pcap deep facts on the five other events
Only inv5 has raw pcaps, but two of FX's fact kinds come from the Zeek logs every event has: **AD actions**
(ad_detect, all six events) and **S6 behaviour** (hours active, beacon period + regularity, no-SNI TLS share).
Arms on A3d's five cloud-judged sets (quals, inv2, inv3, inv4, inv6), Qwen3.5-4B one-token, production question,
re-scored together: **FH** (A5's texts, byte-identical) and **FS** = FH + "[deep facts]" line with only those two
kinds (`a6.deep_line` with no pcap data). **Primary:** pooled AUC against the cloud's call (cloud p >= 0.5; the cloud
saw no facts), FS − FH, paired DeLong, supported if > 0 and p < 0.05. Secondary: per event. Known: A5's pooled
F − A was +0.024 (p < 0.0001) on the same sets; coverage of the new line not yet counted.
