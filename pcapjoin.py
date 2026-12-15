#!/usr/bin/env python3
"""Join consecutive classic pcap files (gzipped or not, same byte order and link type) into one: the 24-byte global
header is written once. Used by day_ingest.py (units of short files) and plan_day.py (probe). pcapng is refused.
  pcapjoin.py        self-check"""
import gzip, os, shutil

MAGICS = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")


def join_pcaps(parts, dst):
    """Classic pcap files with the same link type -> one file (the 24-byte global header written once)."""
    head = None
    with open(dst + ".part", "wb") as fo:
        for p in parts:
            with (gzip.open(p) if p.endswith(".gz") else open(p, "rb")) as fi:
                h = fi.read(24)
                if h[:4] not in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
                    raise ValueError(f"{p}: not a classic pcap (pcapng is not joined)")
                if head is None:
                    head = h; fo.write(h)
                elif h[:4] != head[:4] or h[20:24] != head[20:24]:
                    raise ValueError(f"{p}: byte order or link type differs from {parts[0]}")
                shutil.copyfileobj(fi, fo, 1 << 22)
    os.rename(dst + ".part", dst)


if __name__ == "__main__":
    import struct, tempfile
    d = tempfile.mkdtemp(); hdr = struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 276)
    pk = lambda t: struct.pack("<IIII", t, 0, 4, 4) + b"abcd"
    open(f"{d}/a.pcap", "wb").write(hdr + pk(1)); gzip.open(f"{d}/b.pcap.gz", "wb").write(hdr + pk(2))
    join_pcaps([f"{d}/a.pcap", f"{d}/b.pcap.gz"], f"{d}/j.pcap")
    assert open(f"{d}/j.pcap", "rb").read() == hdr + pk(1) + pk(2)
    open(f"{d}/c.pcap", "wb").write(hdr[:20] + struct.pack("<I", 1) + pk(3))
    try:
        join_pcaps([f"{d}/a.pcap", f"{d}/c.pcap"], f"{d}/k.pcap"); raise SystemExit("link-type mismatch not caught")
    except ValueError:
        pass
    print("self-check ok")
