#!/usr/bin/env python3
"""Extract chosen members of a remote zip with HTTP range requests (no full download). Used for IoMT-TrafficData
(Zenodo record 8116338, CC-BY 4.0; 2.7 GB zip, slow server) to fetch only the small attack captures.
  zip_range.py URL OUTDIR 'substring' ['substring' ...]"""
import io, os, sys, urllib.request, zipfile


class RangeFile(io.RawIOBase):
    def __init__(self, url):
        self.url, self.pos = url, 0
        r = urllib.request.urlopen(urllib.request.Request(url, method="HEAD"), timeout=60)
        self.size = int(r.headers["Content-Length"])

    def seekable(self): return True
    def readable(self): return True
    def tell(self): return self.pos

    def seek(self, off, whence=0):
        self.pos = off if whence == 0 else self.pos + off if whence == 1 else self.size + off
        return self.pos

    def read(self, n=-1):
        if n is None or n < 0:
            n = self.size - self.pos
        if n == 0 or self.pos >= self.size:
            return b""
        end = min(self.size, self.pos + n) - 1
        req = urllib.request.Request(self.url, headers={"Range": f"bytes={self.pos}-{end}"})
        data = urllib.request.urlopen(req, timeout=300).read(); self.pos += len(data)
        return data

    def readinto(self, b):
        d = self.read(len(b)); b[:len(d)] = d; return len(d)


url, out, keys = sys.argv[1], sys.argv[2], sys.argv[3:]
os.makedirs(out, exist_ok=True)
z = zipfile.ZipFile(io.BufferedReader(RangeFile(url), buffer_size=8 << 20))
for info in z.infolist():
    if any(k in info.filename for k in keys):
        dst = os.path.join(out, os.path.basename(info.filename).replace(" ", "_"))
        with z.open(info) as src, open(dst, "wb") as f:
            while True:
                b = src.read(8 << 20)
                if not b:
                    break
                f.write(b)
        print(f"{info.filename} -> {dst} ({os.path.getsize(dst) / 1e6:.1f} MB)", flush=True)
