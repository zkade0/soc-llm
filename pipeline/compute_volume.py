#!/usr/bin/env python3
"""Total network traffic scanned + per-event rate + real-time feasibility, from the Zeek conn.logs.
Sums orig_ip_bytes+resp_ip_bytes (wire bytes incl. headers; falls back to orig_bytes+resp_bytes) and the
time span, per event. Writes datasets/volume.json."""
import glob, gzip, json, os, sys  # noqa

BASE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "datasets")
EVENTS = [("quals","quals"),("inv2","invitationals2"),("inv3","invitationals3"),
          ("inv4","invitationals4"),("inv5","invitationals5"),("inv6","invitationals6")]
out = {}
grand_bytes = 0
for name, d in EVENTS:
    zdir = os.path.join(BASE, d, "zeek")
    wire = 0; flows = 0; tmin = tmax = None
    for f in glob.glob(os.path.join(zdir, "*", "conn.log.gz")):
        for l in gzip.open(f, "rt"):
            if not l.startswith("{"): continue
            try: r = json.loads(l)
            except: continue
            flows += 1
            ob = r.get("orig_ip_bytes"); rb = r.get("resp_ip_bytes")
            if ob is None and rb is None:
                ob = r.get("orig_bytes"); rb = r.get("resp_bytes")
            wire += (ob or 0) + (rb or 0)
            t = r.get("ts")
            if t is not None:
                tmin = t if tmin is None else min(tmin, t)
                tmax = t if tmax is None else max(tmax, t)
    span_h = (tmax - tmin)/3600.0 if (tmin is not None and tmax is not None) else 0
    gb = wire/1e9
    rate_mbs = (wire/1e6)/(span_h*3600) if span_h else 0
    out[name] = {"wire_GB": round(gb,2), "flows": flows, "span_hours": round(span_h,2),
                 "avg_rate_MBps": round(rate_mbs,2), "avg_rate_Mbps": round(rate_mbs*8,1)}
    grand_bytes += wire
    print(f"{name:7} {gb:8.1f} GB  {flows:>10,} flows  {span_h:5.2f} h  avg {rate_mbs:6.2f} MB/s ({rate_mbs*8:.0f} Mbps)", flush=True)
out["_total"] = {"wire_TB": round(grand_bytes/1e12, 3), "wire_GB": round(grand_bytes/1e9, 1)}
print(f"\nTOTAL: {grand_bytes/1e12:.3f} TB ({grand_bytes/1e9:.0f} GB) of wire traffic scanned across all events")
json.dump(out, open(os.path.join(BASE, "volume.json"), "w"), indent=1)
print("wrote", os.path.join(BASE, "volume.json"))
