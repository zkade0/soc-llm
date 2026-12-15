# SOC-LLM toolkit — a small local model for SOC triage, from packet capture to report (V8 G2)

Kaden Zobel, Southern Utah University — 2026-11-16. Code: this repository (branch `v8`, merged to `main`).

## What it is
A pipeline that turns packet captures into a short, ranked list of things a security analyst should look at, using
rule-based detectors plus a **4-billion-parameter model running locally** (Qwen3.5-4B on a Mac mini, no cloud), with
a paid cloud reasoning model used only as a reference. Developed on six days of the 2026 WRCCDC season (5.46 TB of
real red-team-vs-student traffic), then run unchanged on captures that are not CCDC.

## One command on any capture
```
./soc_pcap.py capture.pcap --defended 192.168.1.0/24 [--classify http://<mac>:8097] [--rules <yara dir>]
```
You name the address ranges you defend; everything else follows from that (`zones.py`: inside / outside / direction).
1. **Zeek** with `ingest.zeek` (request bodies, inventory logs, file extraction), `deep/tcpfp.zeek` (TCP/IP stack
   fingerprint per host), `deep/arp.zeek` (ARP claims — Zeek has no ARP log by default) and the FoxIO JA4+ scripts.
2. **Events** in 60-second windows (`events_lib.py`), one line per distinct behaviour.
3. **Verified host facts**: location and direction, whole-capture flow profile, OS from banners (`host_os.py`) and
   from the TCP/IP stack, TLS / HTTP / SSH client fingerprints, server software, services offered, Active Directory
   attacks (`ad_detect.py`: DCSync, ZeroLogon, coercion, remote exec, Kerberoasting), beacon regularity and DNS / TLS
   habits, YARA hits on files carried in the traffic.
4. **Findings** with the evidence behind each; an outside host named by two or more independent kinds of finding
   becomes HIGH.
5. **Local model** (`--classify`): the 4B scores the top distinct events with the host facts attached.
Output: `report.md` (findings, defended-host inventory, model ranking) and `report.json`.

## What the research found (details: docs/*-RESULTS.md, every test pre-registered)
- **Local vs cloud.** The 4B agrees with the cloud model at AUC 0.79–0.99 across five events; on inv5's 199 hand
  labels it scores 0.754 alone. No other local model of 13 tried beat it (A3, A3b).
- **Facts beat prompting.** Giving the 4B verified facts (host profile, IP owner, direction, host type, then the deep
  pcap facts) lifts it step by step: 0.754 → 0.787 → 0.817 (A5, A6; neither step significant alone, p ≈ 0.09); on
  non-web events 0.48 → 0.62 → 0.72 (p = 0.002, 0.019), approaching the cloud's 0.81. A domain-context paragraph
  helped on one event and did not replicate (A3c / A3d).
- **Behaviour first.** Triage over per-host profiles catches every known inv5 red source in 344 calls (A2); a cloud
  cascade at a 5 % budget is the knee (A4, criterion not met).
- **Label-free learning.** A label model over independent noisy signals ties the hand-set rules with a positive
  trend on three planted-attack sets (R2); unsupervised baselines and planted-attack recall with CIs (R3, R4).
- **Deep pcap facts.** TCP/IP fingerprints correct the banner rules on 40 hosts (Samba domain controllers that look
  like Windows; Windows boxes that look like Ubuntu); JA4 finds an implant on 76 Linux hosts that encryption hid from
  hashing; YARA finds mimikatz, the imix implant and two Linux persistence scripts; netmap's red list misses 69 of 139
  AD attackers, and the scoring-engine rule clears 24 of them (AD-FEED).

## Beyond CCDC
| capture | role | rules | local 4B |
|---|---|---|---|
| malware-traffic-analysis 2025-01-22 (fake Authenticator → PowerShell + TeamViewer C2) | development | 3 HIGH = the 3 C2 IPs in the answer key | malware download #1 of 150 |
| malware-traffic-analysis 2026-01-31 (Lumma Stealer) | **held out** | missed | stealer check-in **#10 of 111** |
| IoMT-TrafficData (medical-device lab): Net Scan | — | attacker found (scan + Nmap UAs) | — |
| IoMT: Slow Loris / Slow Read | — | attacker seen, **misnamed** "beacon/C2" | attacker #2–3, low confidence |
| IoMT: ARP Spoofing | development (ARP rule written on it) | HIGH ARP flood on the attacker | attacker's burst #1 |

## Limits (stated plainly)
- "AUC vs cloud" is agreement with another model, not truth; the only hand labels are one day (199, and 40 of the
  first 89 "malicious" were wrong). Local is not free: hardware and electricity.
- Rules written on one infection do not transfer to another family; the model generalises better but still ranks
  routine domain traffic above some attacks.
- WRCCDC captures sit outside the team firewalls: almost no east-west traffic, so pivots and in-team attacks are
  mostly invisible. Only inv5's raw pcaps survive, so the deep-pcap results are one event.
- Behaviour labels (`flow_profile.label`) were written for CCDC and misname slow-HTTP floods elsewhere.

## Reproduce
- Offline results from the working data: `scripts/reproduce.sh` (re-evaluates every saved score, compares each with
  the committed `docs/*-RESULTS.txt`).
- Whole pipeline on a new capture: `soc_pcap.py` (needs `zeek`; `yara` optional; the 4B via `qclassd.py` on any
  Apple-silicon Mac: `mlx-community/Qwen3.5-4B-4bit`).
- Public test captures: malware-traffic-analysis.net exercises (zip password scheme on its About page);
  IoMT-TrafficData (Zenodo 8116338, CC-BY 4.0; `scripts/zip_range.py` pulls single captures).

### Reproduce check (2026-11-16, laptop, 1 min 40 s for all 18 steps)
Every step ran; every decimal number in the committed results re-derived (A1 31/31, A3b 143/143, A4 94/94, A5 76/76,
A6 28/28, R1 17/17, R2 36/36, R2b 45/45, R5 116/116, HOSTOS 39/39, AD-FEED 6/6, …). The only gaps are sections pasted
into a committed file from another script's log (A3's post-hoc by-type split; W2's tail of the W1 run).
