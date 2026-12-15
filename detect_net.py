#!/usr/bin/env python3
"""Find the team networks of a CCDC capture from Zeek conn logs, without knowing the event: every team gets the same
layout, so the teams are the largest group of private /24s whose answering hosts sit at the same last octets.
  detect_net.py ZEEKDIR [ZEEKDIR ...]      (dirs holding conn.log[.gz]; a few midday files are enough)
Prints JSON: team_nets (one /24 per team), team_octet (2 or 3: which octet numbers the team), team_net (covering
CIDR when the teams share a /16), layout (answering last octets shared by most teams), and other private /24s."""
import collections, gzip, ipaddress, json, os, sys

ANSWERED = {"SF", "S1", "S2", "S3", "RSTO", "RSTR"}


def conn_rows(d):
    for name in ("conn.log.gz", "conn.log"):
        f = os.path.join(d, name)
        if os.path.exists(f):
            for l in (gzip.open(f, "rt") if name.endswith(".gz") else open(f)):
                if l.startswith("{") and '"proto":"tcp"' in l:
                    yield json.loads(l)
            return


def detect(rows, min_teams=3, sim=0.5):
    answering = collections.defaultdict(set)          # /24 -> last octets that answered a TCP connection
    for r in rows:
        h = r.get("id.resp_h", "")
        if r.get("conn_state") in ANSWERED and r.get("resp_bytes"):
            try:
                ip = ipaddress.ip_address(h)
            except ValueError:
                continue
            if ip.version == 4 and ip.is_private:
                a, b, c, d = h.split(".")
                answering[f"{a}.{b}.{c}"].add(int(d))
    nets = [n for n, s in answering.items() if len(s) >= 2]
    jac = lambda x, y: len(x & y) / len(x | y)
    parent = {n: n for n in nets}                      # union-find over /24s with similar layouts
    def root(n):
        while parent[n] != n:
            parent[n] = parent[parent[n]]; n = parent[n]
        return n
    for i, x in enumerate(nets):
        for y in nets[i + 1:]:
            if jac(answering[x], answering[y]) >= sim:
                parent[root(x)] = root(y)
    groups = collections.defaultdict(list)
    for n in nets:
        groups[root(n)].append(n)
    best = max(groups.values(), key=lambda g: (len(g), sum(len(answering[n]) for n in g)), default=[])
    if len(best) < min_teams:
        return {"team_nets": [], "note": f"no group of >= {min_teams} /24s with the same layout"}
    best.sort(key=lambda n: tuple(map(int, n.split("."))))
    octs = [n.split(".") for n in best]
    varies = [k for k in range(3) if len({o[k] for o in octs}) > 1]
    team_octet = 3 if varies == [2] else 2 if varies == [1] else None
    count = collections.Counter(d for n in best for d in answering[n])
    layout = sorted(d for d, k in count.items() if k >= len(best) / 2)
    out = {"team_nets": [n + ".0/24" for n in best], "team_octet": team_octet,
           "team_net": f"{octs[0][0]}.{octs[0][1]}.0.0/16" if team_octet == 3 else None,
           "teams": [int(o[team_octet - 1]) for o in octs] if team_octet else list(range(1, len(best) + 1)),
           "layout": layout,
           "other_private_24s": sorted((n + ".0/24" for n in nets if n not in best), key=lambda n: -len(answering[n[:-5]]))[:15]}
    return out


if __name__ == "__main__":
    if len(sys.argv) == 1:  # self-check: 4 teams with the same layout on 10.100.x, plus unrelated nets
        R = [{"id.resp_h": f"10.100.{t}.{d}", "conn_state": "SF", "resp_bytes": 1} for t in (101, 102, 103, 104) for d in (2, 17, 60)]
        R += [{"id.resp_h": "10.100.200.5", "conn_state": "SF", "resp_bytes": 1}, {"id.resp_h": "10.100.200.6", "conn_state": "SF", "resp_bytes": 1},
              {"id.resp_h": "192.168.50.3", "conn_state": "SF", "resp_bytes": 1}, {"id.resp_h": "8.8.8.8", "conn_state": "SF", "resp_bytes": 1}]
        o = detect(R)
        assert o["team_nets"] == [f"10.100.{t}.0/24" for t in (101, 102, 103, 104)] and o["team_octet"] == 3, o
        assert o["team_net"] == "10.100.0.0/16" and o["layout"] == [2, 17, 60] and o["teams"] == [101, 102, 103, 104], o
        R2 = [{"id.resp_h": f"10.{t}.1.{d}", "conn_state": "SF", "resp_bytes": 1} for t in (1, 2, 3) for d in (10, 20)]
        assert detect(R2)["team_octet"] == 2 and detect(R2)["team_net"] is None
        print("self-check ok")
    else:
        print(json.dumps(detect(r for d in sys.argv[1:] for r in conn_rows(d)), indent=1))
