#!/usr/bin/env python3
"""Network zones, per environment (zones/<name>.json): which address ranges are DEFENDED (the blue team's machines),
how a defended address maps to its unit (a team, a site, a VLAN), and known infrastructure. Everything that reasons
about "inside vs outside" reads this, so a new network is a new JSON file, not a code change.

  zone(ip)            -> "defended" | "known_infra" | "private" (not defended: in WRCCDC the competition network,
                         where red and the scoring engine live) | "internet" | "multicast" | "link-local" | "invalid"
  unit(ip)            -> the defended unit (WRCCDC: team = third octet) or None
  direction(src, dst) -> "internal" (same unit) | "cross-unit" | "outbound-internet" | "outbound-private" |
                         "inbound-internet" | "inbound-private" | "external" (neither end defended) | None
  describe(ip)        -> the human/model-readable location string the labelling page and A5 use
  ./zones.py [--zones zones/wrccdc.json] IP [IP ...]"""
import ipaddress, json, os, sys
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_CFG = {}


def load(path=None):
    path = path or os.environ.get("SOC_ZONES") or os.path.join(HERE, "zones", "wrccdc.json")
    if path not in _CFG:
        c = json.load(open(path))
        c["_def"] = [ipaddress.ip_network(n) for n in c["defended"]]
        c["_infra"] = [ipaddress.ip_network(n) for n in c.get("known_infra", [])]
        _CFG[path] = c
    return _CFG[path]


def _ip(h):
    try:
        return ipaddress.ip_address(h)
    except (ValueError, TypeError):
        return None


def zone(h, cfg=None):
    c = cfg or load(); ip = _ip(h)
    if ip is None:
        return "invalid"
    if any(ip in n for n in c["_def"]):
        return "defended"
    if any(ip in n for n in c["_infra"]):
        return "known_infra"
    if ip.is_multicast:
        return "multicast"
    if ip.is_link_local:
        return "link-local"
    return "private" if ip.is_private else "internet"


def unit(h, cfg=None):
    c = cfg or load()
    if zone(h, c) != "defended":
        return None
    if c.get("unit") == "third_octet":
        return int(str(h).split(".")[2])
    net = next(n for n in c["_def"] if _ip(h) in n)
    return str(net)


def direction(s, d, cfg=None):
    c = cfg or load()
    zs, zd = zone(s, c), zone(d, c)
    if zs == "invalid" or zd == "invalid":
        return None
    if zs == "defended" and zd == "defended":
        return "internal" if unit(s, c) == unit(d, c) else "cross-unit"
    if zs == "defended":
        return "outbound-internet" if zd == "internet" else "outbound-private"
    if zd == "defended":
        return "inbound-internet" if zs == "internet" else "inbound-private"
    return "external"


def describe(h, cfg=None):
    """Location string, unchanged from the labelling page / A5 wording for WRCCDC."""
    c = cfg or load(); z = zone(h, c)
    if z == "invalid":
        return "not an IP"
    if z == "defended":
        u = unit(h, c)
        return f"{c.get('unit_label', 'team')} network 10.100.{u}.x" if c.get("unit") == "third_octet" else f"defended network {u}"
    return {"known_infra": "known infrastructure", "multicast": "multicast/broadcast", "link-local": "link-local",
            "private": "private, outside team networks", "internet": "public internet"}[z]


if __name__ == "__main__":
    args = sys.argv[1:]
    cfg = None
    if args[:1] == ["--zones"]:
        cfg = load(args[1]); args = args[2:]
    for h in args:
        print(h, zone(h, cfg), unit(h, cfg), describe(h, cfg))
