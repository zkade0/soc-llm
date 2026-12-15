#!/usr/bin/env python3
"""Beacon test for one (src, dst, port) series of connection start times (V7-PLAN.md J1), used by context.py.
  regular      gaps (> 0.5 s, so one check-in's burst counts once) have median absolute deviation < 0.2 x median gap
               (the v6 rule; beaten by sleep jitter)
  steady-rate  bucket = 10 x median gap (1-60 min); over the active span (>= 6 buckets) >= 90% of buckets are non-empty
               and the per-bucket counts have coefficient of variation < 0.5 (jitter moves check-ins, not the rate)
  beacon.py                                   self-check
  beacon.py --eval ZEEKDIR --netmap NETMAP    V7-PLAN.md J2: jitter injection on the C2 series + real-log counts"""
import ipaddress, statistics

MIN_CONNS, MIN_SPAN = 20, 1200


def beacon(ts):
    """ts: sorted start times. Returns (test, median gap) or None."""
    if len(ts) < MIN_CONNS or ts[-1] - ts[0] < MIN_SPAN:
        return None
    gaps = [b - a for a, b in zip(ts, ts[1:]) if b - a > 0.5]
    if len(gaps) < MIN_CONNS - 1:
        return None
    med = statistics.median(gaps)
    if med <= 0:
        return None
    if statistics.median(abs(g - med) for g in gaps) < 0.2 * med:
        return "regular", med
    bucket = min(3600, max(60, 10 * med))
    n = int((ts[-1] - ts[0]) // bucket)
    if n < 6:
        return None
    counts = [0] * n
    for t in ts:
        i = int((t - ts[0]) // bucket)
        if i < n:  # the last, partial bucket is dropped
            counts[i] += 1
    mean = sum(counts) / n
    if sum(c > 0 for c in counts) >= 0.9 * n and statistics.pstdev(counts) < 0.5 * mean:
        return "steady-rate", med
    return None


def beacon_to(ts, dst):
    """beacon() as used by context.py (V7-PLAN.md deviation J1b): the steady-rate test only counts for destinations
    that are not public-internet, broadcast or multicast addresses; CCDC red-team infrastructure sits on in-range
    addresses, and timers to public services (resolvers, CDNs, telemetry) are what steady-rate otherwise adds."""
    b = beacon(ts)
    if b and b[0] == "steady-rate":
        try:
            ip = ipaddress.ip_address(dst)
            if ip.is_global or ip.is_multicast or dst.endswith(".255"):
                return None
        except ValueError:
            return None
    return b


def sleep_loop(start, n, interval, j, rnd):
    t, out = start, [start]
    for _ in range(n - 1):
        t += interval * (1 + rnd.uniform(-j, j)); out.append(t)
    return out


def jitter_gaps(ts, j, rnd):
    """Fair jitter harness (V7-PLAN.md J1b follow-up): keep each REAL inter-arrival gap and perturb only it by
    (1 + U(-j, +j)), so the real count, overall span and operator pauses survive. The old sleep_loop harness replaced
    every gap with a constant median interval, which collapsed series that really spanned hours (check-ins with long
    pauses) into dense ~8-minute bursts under MIN_SPAN -- 103/452 Inv6 C2 series then failed even at j=0, an artefact
    of the harness, not of jitter. At j=0 this returns ts unchanged."""
    out = [ts[0]]
    for a, b in zip(ts, ts[1:]):
        out.append(out[-1] + (b - a) * (1 + rnd.uniform(-j, j)))
    return out


if __name__ == "__main__":
    import argparse, collections, glob, gzip, json, os, random
    a = argparse.ArgumentParser()
    a.add_argument("--eval")
    a.add_argument("--netmap")
    args = a.parse_args()
    if not args.eval:
        r = random.Random(0)
        assert beacon(sleep_loop(0, 500, 60, 0, r))[0] == "regular"
        for j in (0.5, 1.0):
            b = beacon(sleep_loop(0, 500, 60, j, r))
            assert b and b[0] == "steady-rate", (j, b)
        burst = [h * 3600 + k * 15 + r.uniform(-7, 7) for h in range(8) for k in range(30)]  # hourly bursts: a person
        burst.sort()
        assert beacon(burst) is None
        assert beacon_to(sleep_loop(0, 500, 60, 1.0, r), "8.8.8.8") is None
        assert beacon_to(sleep_loop(0, 500, 60, 1.0, r), "10.193.202.204")[0] == "steady-rate"
        assert beacon_to(sleep_loop(0, 500, 60, 0, r), "8.8.8.8")[0] == "regular"
        few = sleep_loop(0, 15, 60, 0, r)                                    # too few connections
        assert beacon(few) is None
        real = sorted(h * 1800 + k * 60 + r.uniform(-5, 5) for h in range(8) for k in range(25))  # bursts over hours
        assert jitter_gaps(real, 0, r) == real                               # j=0 is the identity
        jg = jitter_gaps(real, 1.0, r)
        assert abs((jg[-1] - jg[0]) - (real[-1] - real[0])) < 0.35 * (real[-1] - real[0])  # span preserved, not collapsed
        assert len(jitter_gaps(real, 0.5, r)) == len(real)                   # count preserved
        print("self-check ok")
    else:
        role = {n[0]: n[1] for n in json.load(open(args.netmap))["nodes"]}
        series = collections.defaultdict(list)
        for f in glob.glob(os.path.join(args.eval, "*", "conn.log.gz")):
            for l in gzip.open(f, "rt"):
                if l.startswith("{"):
                    x = json.loads(l)
                    if role.get(x.get("id.orig_h")) == "team":
                        series[(x["id.orig_h"], x["id.resp_h"], x["id.resp_p"])].append(x["ts"])
        for s in series.values():
            s.sort()
        # real logs: beacons by destination role, old rule vs J1
        old, new, nb = collections.Counter(), collections.Counter(), collections.Counter()
        for (s, d, p), ts in series.items():
            b = beacon(ts)
            r_ = role.get(d) or "unknown"
            if b:
                new[r_] += 1
                old[r_] += b[0] == "regular"
                nb[r_] += bool(beacon_to(ts, d))
        print("real team-host series flagged, by destination role (old rule -> J1 -> J1b):")
        for r_ in sorted(new, key=lambda r_: -new[r_]):
            print(f"  {r_:<12} {old[r_]:>5} -> {new[r_]:>5} -> {nb[r_]}")
        bad = lambda c: sum(v for k, v in c.items() if k not in ("red", "c2"))
        for name, c in (("J1", new), ("J1b", nb)):
            print(f"  not red/C2, {name}: {bad(old)} -> {bad(c)} (+{(bad(c) - bad(old)) / max(1, bad(old)):.0%}; criterion <= +25%)")
        # jitter injection on the team -> C2 series, two harnesses:
        #   collapse  old (V7 J2): rebuild as count x median-interval sleep loop -- destroys real pauses/span
        #   fair      new: keep each real gap, jitter only it (jitter_gaps) -- real count, span and pauses survive
        c2 = [(k, ts) for k, ts in series.items() if role.get(k[1]) == "c2" and beacon_to(ts, k[1])]
        short = sum((ts[-1] - ts[0]) < MIN_SPAN for _, ts in
                    ((k, sleep_loop(ts[0], len([1 for a, b in zip(ts, ts[1:]) if b - a > 0.5]) + 1,
                                    statistics.median([b - a for a, b in zip(ts, ts[1:]) if b - a > 0.5]), 0,
                                    random.Random(0))) for k, ts in c2))
        print(f"\njitter injection on {len(c2)} team -> C2 series detected on the real logs (3 seeds each);"
              f" {short} become < {MIN_SPAN // 60} min under the collapse harness and can never pass:")
        print(f"  {'j':<5} {'old rule (collapse)':>20} {'J1b (collapse)':>16} {'J1b (fair)':>14}")
        for j in (0, 0.25, 0.5, 0.75, 1.0):
            oc = nc = nf = tot = 0
            for seed in range(3):
                rnd = random.Random(seed)
                for k, ts in c2:
                    gaps = [b - a for a, b in zip(ts, ts[1:]) if b - a > 0.5]
                    coll = sleep_loop(ts[0], len(gaps) + 1, statistics.median(gaps), j, rnd)
                    bc = beacon_to(coll, k[1]); nc += bool(bc); oc += bool(bc) and bc[0] == "regular"
                    nf += bool(beacon_to(jitter_gaps(ts, j, rnd), k[1])); tot += 1
            if tot:
                print(f"  {j:<5} {oc / tot:>19.1%} {nc / tot:>16.1%} {nf / tot:>14.1%}")
            else:
                print(f"  {j:<5} {'n/a (no team->C2 beacon pairs)':>52}")
