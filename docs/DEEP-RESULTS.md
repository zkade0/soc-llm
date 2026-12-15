# DEEP results — deep pcap facts (S3 / S4 / S5 / TCP/IP / S6), A6, and the tool on non-CCDC captures (G2)
(2026-11-16; pre-registration: DEEP-PREREG.md; raw outputs: A6-RESULTS.txt, `deep_report.py` printout)

## Sensing (inv5, one new Zeek pass over 665 captures on the three Macs, ~10 min)
| item | result | V8-PLAN criterion |
|---|---|---|
| **TCP/IP OS** (SYN / SYN-ACK: initial TTL, window, options) | 276 team hosts typed; agrees with banner typing (host_os.py) on 222 / 262 (85 %); 14 untyped hosts now typed. The 40 disagreements are two roles: every `.98` (banners "Windows" because it serves NTLM; stack = Linux → Ubuntu running Samba AD, domain COWBUNTU) and every `.17` (banners "Linux" from Ubuntu lookups; stack = Windows, TTL 128 → the box mimikatz was pushed to). The stack is right in both: banner rules credit a service, not the OS. Team gateways (`.1`) answer with a Linux stack; no TTL-255 devices. | (new, Kaden) |
| **S3 JA4** | Every TLS / HTTP / SSH session fingerprinted. Two TLS client fingerprints go **only** to the C2 server 10.213.37.35: `t13i751000_…` from 53 Linux team hosts and `t13i681100_…` from 23 cow-cctv (`.175`) servers — the imix **Linux** implant, which travelled over HTTPS and so could not be hashed (C2-BINARIES.md). JA4 finds every infected Linux box anyway. | partly met: tool identified, but ">= 2 events" can't be tested — only inv5's pcaps survive |
| **S4 YARA** | 751 rule files (signature-base + `yara/ccdc_c2.yar`); 269 files extracted, 18 transfers / 5 distinct files hit: mimikatz (2 DCs), imix Windows (11 hosts; one truncated copy), linPEAS (the 778 KB "reverse shell + persistence" match is the linPEAS enumeration script red downloaded to 10.100.100.103 — see REVSHELLS.md) and a small persistence script. CrowdStrike Falcon on the Macs did not fire. | met |
| **S5 inventory** | software.log + known_services.log: team server versions (OpenSSH 9.6p1 Ubuntu ×74, OpenSSH 10.0 ×72, OpenSSH_for_Windows 9.5 ×42, IIS 10, Apache 2.4.52, nginx 1.24, Express); red's client tools (OpenSSH, Nmap SSH/NSE, Go, paramiko, PuTTY/MoTTY); 265 team hosts with services. | asset table met; netmap role accuracy not re-measured |
| **S6 features** (all six events) | DNS-name entropy, NXDOMAIN / TXT share, TLS no-SNI / self-signed share, distinct SNIs, hours active, beacon regularity. On inv5's 106 hand-labelled sources: flow profile 0.675 → + S6 0.644 (p = 0.42). Single features: hours active 0.69, beacon regularity 0.61; DNS entropy 0.30 (inverted — red barely uses DNS; CDN names look random). Evaluated before the prereg file was written (criterion from V8-PLAN). | **not met** |

## A6 — deep facts to the 4B (inv5, 199 hand labels)
| arm | sample AUC | non-HTTP |
|---|---|---|
| A plain (production) | 0.754 [0.668–0.830] | 0.483 |
| FH A5 facts + direction + host type | 0.787 [0.705–0.861] | 0.618 |
| **FX FH + deep pcap facts** | **0.817 [0.733–0.892]** | **0.718** |

**Primary FX − FH = +0.030, p = 0.092 → not supported.** FX − A +0.063 (p = 0.079). Non-HTTP FX − FH +0.100, p = 0.019
(secondary, uncorrected). Every fact layer moves the same way; non-HTTP went 0.48 → 0.62 → 0.72 across A5 and A6
(the cloud model: 0.81). Honest reading: facts help most where the event text alone says least, but n = 199 cannot
separate one layer from the next.

## G2 — the same tool on captures that are not CCDC (`soc_pcap.py`)
`./soc_pcap.py capture.pcap --defended 10.1.17.0/24 [--classify http://mac:8097]` — Zeek + JA4 + TCP/IP + YARA +
host facts + rule findings + optional 4B ranking, one report. Enterprise detectors (raw-IP HTTP, no user agent,
request-level beacons, script/executable downloads, remote-access tools, TLS on odd ports, IPs with no DNS lookup,
cert failures per server, and "outside host with >= 2 independent warning signs" → HIGH) were written on one
capture and then frozen.

| capture (malware-traffic-analysis.net) | role | rules (HIGH) | local 4B rank of the answer |
|---|---|---|---|
| 2025-01-22 fake Google Authenticator → PowerShell + TeamViewer C2 | development | **3 HIGH = exactly the 3 C2 IPs in the answer key**, no false HIGH (tuned here) | malware download #1, PowerShell scripts #2 and #4 of 150 |
| 2026-01-31 Lumma Stealer → whitepepper.su, two .cc follow-ups | **held out** | **nothing** (0 HIGH; only cert noise) | Lumma check-in **#10 of 111**, first .cc server #28; ranks 1–9 are normal AD activity (failed Kerberos pre-auth, SAMR) |
| 2025-06-13 "It's a trap!" | held out, no answer key | infected client singled out (no-user-agent HTTP to Cloudflare IPs), 0 HIGH | — |

Reading: rules written on one infection do not transfer to a different family (overfit, as expected); the local
model, given the host facts, still puts the stealer near the top of a short list — the case for keeping the LLM
in the loop. Medical (IoMT-TrafficData, Zenodo 8116338, CC-BY) captures are being pulled for the same test.

### Why Zeek has no ARP log (Kaden's question) and what was added
Zeek is built around connections — IP flows between two addresses and ports, and the protocols inside them. ARP sits
below IP (a local broadcast: "who has 10.10.10.1? tell me your MAC"), so there is no connection for conn.log to hold.
Zeek does decode ARP (`arp_request`, `arp_reply`, `bad_arp` events) but ships no script that logs it, because on big
networks ARP is constant noise. ARP spoofing is only visible there, so `deep/arp.zeek` (arpwatch-style) now writes
arp.log: per (IP, MAC) claim, its count, gratuitous replies, and whether the IP was earlier claimed by another MAC.
On IoMT "ARP Spoofing 01" the classic test (one IP, two MACs) did **not** fire; the attacker 10.10.10.252 instead sent
352,681 ARP messages against 11–399 from every other device, so `soc_pcap.py` also flags any host sending >= 1,000 ARP
messages and >= 100x the median. Both rules were added after seeing the dataset's attack list and this capture's
arp.log (development, not a held-out result).

### Medical-device network (IoMT-TrafficData, Zenodo 8116338, CC-BY 4.0; lab LAN 10.10.10.0/24; attacker 10.10.10.252)
Pulled by HTTP range (`scripts/zip_range.py`) — only four captures, not the 2.7 GB zip. Detectors as frozen after
the malware-traffic-analysis development capture, except the ARP rules above.
| capture (label = the attack) | rules | local 4B |
|---|---|---|
| Net Scan | attacker found: "scan" behaviour (1.6 M flows, 65,536 ports, 0 % established) + 59 Nmap Scripting Engine user agents (MED, no HIGH) | — |
| Slow Loris | attacker's flows found but **mislabelled "beacon/C2"** (flow_profile's labels were written for CCDC); attacker's TCP stack (Linux) disagrees with its browser banner | attacker's 393 / 1,010-connections-a-minute bursts rank #2–3 of 14, but only p ≈ 0.4 |
| Slow Read | same mislabel ("beacon/C2") | attacker's 1,005 connections / minute to port 80 ranks #2 of 12, p ≈ 0.38 |
| ARP Spoofing 01 | before arp.zeek: nothing relevant; after: **HIGH ARP flood** on the attacker | attacker's probe burst top-ranked (p 0.71) |
Reading: the tool runs unchanged on a hospital-device network (the medical web server is typed Linux / nginx 1.18 /
MQTT 1883 from the stack and banners); scans and floods are found, slow-HTTP DoS is seen but misnamed, and the 4B
ranks the attacker's activity near the top without being confident.

### S5 second half — are the inferred host roles right? (`s5.py`, S5-RESULTS.txt)
host_os.py's roles (destination ports seen >= 3 times in events) vs Zeek's known_services (completed handshake +
protocol analyzer confirmation) on inv5's 274 team hosts: **452 roles agree, 2 invented, 122 missed (Jaccard 0.78)**.
host_os never names DNS (41), DHCP (29) or Kerberos (7) servers — UDP / Kerberos services its port parse never
credits — and misses 26 web servers. So the event-port roles are precise but incomplete; where a deep pass exists,
known_services is the better role source (soc_pcap.py's inventory already uses it). netmap's role accuracy itself
was not re-scored (no role ground truth beyond these two observers).

## A6b — the non-pcap deep facts on the five other events (A6b-RESULTS.txt)
FH (A5's facts) vs FS (+ AD actions + S6 behaviour), agreement with the cloud's call: quals 0.973 → 0.981, inv2
0.774 → 0.822, inv3 0.941 → 0.952, inv4 0.787 → 0.770, inv6 0.985 → 0.975. **Pooled 0.918 → 0.917 (p = 0.72): not
supported.** Outside inv5, AD actions and S6 behaviour don't move the 4B toward the cloud; A6's inv5 gain came with
the pcap facts (TCP/IP OS, JA4, YARA, software), which only inv5 has.
