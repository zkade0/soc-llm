# Protocol on the web ports (Inv5): would "HTTP only on 80, TLS only on 443" have stopped the C2?

Prompted by a CCDC Discord exchange (2026-09-29): a blue-team tip to let only real HTTP out on port 80, and a red-team
reply that they would then make beacons on 80 real HTTP with normal headers. `port_protocols.py` classifies every Inv5
TCP connection between a team host and the other side on 80/443/8080/8443/8000/8089/9997 by what Zeek logged for it:
http1 (http.log, HTTP/1.x method), h2c (`PRI *`, cleartext HTTP/2), tls (ssl.log), other (payload, neither), empty (no
client payload). Roles from netmap.py. Runtime 1.5 min on the B60 box.

| port | dir | other side | http1 | h2c | tls | other | empty |
|---|---|---|---|---|---|---|---|
| 80 | out | **c2** | 39 | **828,124** | 0 | 1,598 | 196,939 |
| 443 | out | **c2** | 0 | **311,637** | 317 | 7,486 | 1,025 |
| 80 | out | internet | 30,493 | 0 | 0 | 1,154 | 5,128 |
| 443 | out | internet | 0 | 0 | 51,792 | 32,297 | 18,787 |
| 80 | in | other outside hosts | 84,049 | 0 | 0 | 98 | 13,687 |
| 443 | in | other | 0 | 0 | 20,378 | 386 | 1,454 |
| 80 | in | red | 53,427 | 0 | 0 | 6,554 | 54,087 |
| 443 | in | red | 14 | 0 | 2,153 | 2,992 | 19,479 |
| 8000 | in | red | 208 | 0 | 0 | 2,152 | 2,355 |
| 8080 / 8443 | out | other | 108 / 0 | 0 | 0 / 138 | 0 / 3 | 12 / 9 |

Findings:
- The Realm/imix C2 (gRPC) spoke **cleartext HTTP/2 on both 80 and 443**: 99.9-100% of its connections with payload
  were not the port's usual protocol. A protocol-enforcing egress rule (HTTP/1.x only on 80, TLS only on 443) would
  have cut essentially all ~1.14M C2 connections, in all 25 teams.
- Legitimate outbound traffic fits the rule: to the internet, port 80 is HTTP/1.x and 443 is TLS. The "other" there
  is almost all capture artefacts, not other protocols: connections that started in an earlier pcap file, so Zeek saw
  only keep-alives or the middle of a TLS stream (e.g. 63 B / 0 B, history `DTFaXfA`).
- 8080, 8089 and 9997 carried almost nothing between teams and the outside on Inv5: no scored 8080 service and no
  Splunk management or forwarder traffic crossed the boundary. Port 8000 saw only red-team probes (1-byte payloads).
  Other events may score these; a protocol rule must then allow what the scorer sends (HTTP on 8080/8000, TLS on 8089,
  Splunk-to-Splunk on 9997).

If the red team moves to real HTTP/1.1 on 80 ("make it look like HTTP headers"):
- Lost: the h2c events (A2) and the gRPC method names (B1); protocol-enforcing firewalls stop helping.
- Kept or better: Zeek then parses every request (URI, user-agent, 512 bytes of each POST body), YARA on delivered
  implants, Suricata's content rules, destination role (known red/C2 addresses), and the beacon rule in context.py.
- Weak spot: the beacon rule needs >= 20 connections over >= 20 min with gaps whose median absolute deviation is
  < 20% of the median gap. Inv5's beacons were every 4-5 s and near-perfectly regular; strong random jitter would
  get past it. A jitter-tolerant test (e.g. connection-count regularity per 10-minute bucket) is the next thing
  to add if that happens.
