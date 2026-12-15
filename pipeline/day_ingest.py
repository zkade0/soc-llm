#!/usr/bin/env python3
"""Phase 1 of a whole-day run (one per Mac, no LLM): for each pcap in FILELIST, download it, run Zeek on it (gzip'd
pcaps are streamed through gunzip, never stored uncompressed), and turn the logs into events (events_lib, 60 s
windows). Writes OUT/events/<file>.jsonl.gz, keeps OUT/pcap/<file> and gzipped Zeek logs in OUT/zeek/<file>/.
Resumable: files whose events already exist are skipped. The next download runs while the current file is processed.
A FILELIST line may name several consecutive pcaps (space-separated): they are joined into one pcap first (events of
events with seconds-long files, e.g. Quals: fewer connections cut at file edges, one Suricata rule load per unit).
  day_ingest.py --comp invitationals5 --files my_files.txt --out ~/wrccdc/invitationals5 [--window 60]
                [--source URL-or-dir (default: the WRCCDC 2026 archive for --comp)] [--delete-pcap]"""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import argparse, collections, datetime, glob, gzip, hashlib, json, os, shutil, socket, subprocess, threading, time
try:  # optional: YARA scan of files Zeek extracted (ingest.zeek), rules precompiled to yara/rules.bin (V6-PLAN.md B6)
    import yara
    _RULES = yara.load(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "yara", "rules.bin"))
except Exception:
    _RULES = None
from events_lib import events
from pcapjoin import join_pcaps

a = argparse.ArgumentParser()
a.add_argument("--comp", required=True)
a.add_argument("--files", required=True)
a.add_argument("--out", required=True)
a.add_argument("--window", type=int, default=60)
a.add_argument("--source", help="archive URL or local directory holding the pcaps")
a.add_argument("--delete-pcap", action="store_true", help="remove each downloaded pcap once its logs are written")
args = a.parse_args()
BASE = (args.source or f"https://archive.wrccdc.org/pcaps/2026/{args.comp}").rstrip("/") + "/"
LOCAL = os.path.isdir(os.path.expanduser(BASE))
out = os.path.expanduser(args.out)
for d in ("events", "pcap", "zeek"):
    os.makedirs(os.path.join(out, d), exist_ok=True)
units = {l.split()[0] + (f"+{len(l.split()) - 1}.pcap" if len(l.split()) > 1 else ""): l.split()
         for l in open(args.files) if l.strip()}   # unit name -> its pcaps
files = list(units)


def hosts(text):
    """src/dst from the event text: 'TYPE src[:port] -> dst[:port] ...' or 'CONN-SUMMARY src made ...'."""
    t = text.split(" ")
    strip = lambda h: h.rsplit(":", 1)[0] if h.count(":") == 1 else h  # IPv4:port -> IPv4 (IPv6 left as-is)
    if len(t) > 3 and t[2] == "->":
        return strip(t[1]), strip(t[3])
    return (t[1] if len(t) > 1 else None), None


def fetch(f):
    if LOCAL:
        return os.path.join(os.path.expanduser(BASE), f)
    dst = os.path.join(out, "pcap", f)
    if not os.path.exists(dst):
        part = dst + ".part"
        for attempt in range(8):  # the archive resets connections under load (curl exit 56); retry, don't crash the run
            try:
                if os.path.exists(part):
                    os.remove(part)  # a failed attempt can leave a partial/empty .part
                subprocess.run(["curl", "-fsSL", "--retry", "5", "--retry-connrefused",
                                "--connect-timeout", "20", "--speed-limit", "1024", "--speed-time", "30",
                                "--limit-rate", os.environ.get("DL_RATE", "0"),  # be gentle with the archive (G1: 8M)
                                "-o", part, BASE + f], check=True)  # abort a stalled transfer (<1KB/s for 30s) so the retry loop can take over
                if not os.path.exists(part) or os.path.getsize(part) == 0:
                    raise RuntimeError("curl exited 0 but produced no data")
                os.rename(part, dst)
                break
            except (subprocess.CalledProcessError, OSError, RuntimeError):
                if attempt == 7:
                    raise
                time.sleep(min(30, 2 ** attempt))
    return dst


def download(u):
    parts = units[u]
    if len(parts) == 1:
        return fetch(parts[0])
    dst = os.path.join(out, "pcap", u)
    if not os.path.exists(dst):
        got = [fetch(p) for p in parts]
        join_pcaps(got, dst)
        if not LOCAL:
            for p in got:
                os.remove(p)
    return dst


def process(f, pcap):
    zd = os.path.join(out, "zeek", f)
    shutil.rmtree(zd, ignore_errors=True); os.makedirs(zd)
    ingest = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "ingest.zeek")
    if f.endswith(".gz"):  # stream-decompress into zeek, then close our pipe end so a short-reading zeek can't deadlock gzip
        src = subprocess.Popen(["gzip", "-dc", pcap], stdout=subprocess.PIPE)
        subprocess.run(["zeek", "-C", "-r", "-", ingest], stdin=src.stdout, cwd=zd,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        src.stdout.close()  # without this, if zeek exits before reading all input, gzip blocks forever and src.wait() hangs
        src.wait()
    else:  # read the pcap directly -- no cat|zeek pipe to deadlock on a big file zeek stops reading early
        subprocess.run(["zeek", "-C", "-r", os.path.abspath(pcap), ingest], cwd=zd,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if shutil.which("suricata-run"):  # optional second sensor: Suricata + ET Open on the same pcap -> alerts as suricata.log
        subprocess.run(["suricata-run", os.path.abspath(pcap), zd], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        eve = os.path.join(zd, "eve.json")
        if os.path.exists(eve):
            with open(eve) as fi, open(os.path.join(zd, "suricata.log"), "w") as fo, \
                    open(os.path.join(zd, "suricata_proto.log"), "w") as fp:
                for l in fi:
                    e = json.loads(l)
                    t = e.get("event_type")
                    keep_proto = (t == "http" and e.get("http", {}).get("version") == "2" and e["http"].get("url")) or \
                        (t == "smb" and e.get("smb", {}).get("command") not in (None, "SMB2_COMMAND_NEGOTIATE_PROTOCOL",
                                                                                "SMB2_COMMAND_SESSION_SETUP", "SMB2_COMMAND_SESSION_LOGOFF"))
                    if t == "alert" or keep_proto:
                        e["ts"] = datetime.datetime.fromisoformat(e["timestamp"]).timestamp()
                        (fo if t == "alert" else fp).write(json.dumps(e) + "\n")
            os.remove(eve)
    xd = os.path.join(zd, "extract_files")
    if os.path.isdir(xd):  # extracted executables/scripts: hash, YARA-scan, keep one copy per sha256 in OUT/files/
        os.makedirs(os.path.join(out, "files"), exist_ok=True)
        fts = {}  # fuid -> ts, so each YARA record lands in the same time window as its FILE event
        if os.path.exists(os.path.join(zd, "files.log")):
            for l in open(os.path.join(zd, "files.log")):
                if l.startswith("{"):
                    r = json.loads(l); fts[r["fuid"]] = r["ts"]
        with open(os.path.join(zd, "yara.log"), "w") as fy:
            for fn in os.listdir(xd):
                fp_ = os.path.join(xd, fn)
                h = hashlib.sha256(open(fp_, "rb").read()).hexdigest()
                rules = [m.rule for m in _RULES.match(fp_, timeout=30)] if _RULES else []
                fy.write(json.dumps({"ts": fts.get(fn, 0), "fuid": fn, "sha256": h, "yara": rules, "size": os.path.getsize(fp_)}) + "\n")
                dst = os.path.join(out, "files", h)
                if not os.path.exists(dst):
                    shutil.move(fp_, dst)
        shutil.rmtree(xd, ignore_errors=True)
    recs = collections.defaultdict(list)
    for p in glob.glob(os.path.join(zd, "*.log")):
        recs[os.path.basename(p)[:-4]] = [json.loads(l) for l in open(p) if l.startswith("{")]
    by_win = collections.defaultdict(lambda: collections.defaultdict(list))  # windows aligned to absolute time
    for name, rs in recs.items():
        for r in rs:
            if "ts" in r:
                by_win[int(r["ts"] // args.window) * args.window][name].append(r)
    rows = []
    for w, wrecs in sorted(by_win.items()):
        for sig, text, ts in events(wrecs, args.window):
            src, dst = hosts(text)
            rows.append({"comp": args.comp, "file": f, "window_start": w, "ts": ts, "type": sig[0],
                         "sig": json.dumps(sig), "src": src, "dst": dst, "text": text[:600]})
    tmp = os.path.join(out, "events", f + ".jsonl.gz.part")
    with gzip.open(tmp, "wt") as g:
        g.writelines(json.dumps(r) + "\n" for r in rows)
    os.rename(tmp, tmp[:-5])
    for p in glob.glob(os.path.join(zd, "*.log")):  # keep the zeek logs, compressed
        subprocess.run(["gzip", "-f", p])
    return len(rows), sum(len(v) for v in recs.values())


todo = [f for f in files if not os.path.exists(os.path.join(out, "events", f + ".jsonl.gz"))]
print(f"{args.comp}: {len(files)} files assigned, {len(files) - len(todo)} already done, {len(todo)} to go", flush=True)
t0, tot_ev, tot_bytes = time.time(), 0, 0
nxt = {}
for i, f in enumerate(todo):
    if i == 0:
        nxt[f] = download(f)
    if i + 1 < len(todo):  # prefetch the next file while this one is processed
        th = threading.Thread(target=lambda g=todo[i + 1]: nxt.__setitem__(g, download(g)))
        th.start()
    else:
        th = None
    pcap = nxt.pop(f, None) or download(f)  # a failed prefetch (download thread died) is retried here, not a KeyError
    n_ev, n_rec = process(f, pcap)
    tot_ev += n_ev; tot_bytes += os.path.getsize(pcap)
    if args.delete_pcap and not (LOCAL and len(units[f]) == 1):  # never delete the caller's own files
        os.remove(pcap)
    el = time.time() - t0
    print(f"[{i+1}/{len(todo)}] {f}: {n_rec} zeek records -> {n_ev} events | total {tot_ev} events, "
          f"{tot_bytes/2**30:.1f} GiB in {el/60:.1f} min ({tot_bytes/2**20/el:.0f} MiB/s)", flush=True)
    if th:
        th.join()
el = time.time() - t0
now = lambda t: datetime.datetime.fromtimestamp(t).isoformat(timespec="seconds")
with open(os.path.join(out, f"timing-{os.environ.get('WORKER', socket.gethostname())}.jsonl"), "a") as tf:  # how long this Mac's share took
    tf.write(json.dumps({"phase": "ingest", "host": os.environ.get("WORKER", socket.gethostname()), "files": len(todo), "events": tot_ev,
                         "gib": round(tot_bytes / 2**30, 2), "start": now(t0), "end": now(time.time()),
                         "seconds": round(el)}) + "\n")
print(f"INGEST DONE: {len(todo)} files, {tot_bytes/2**30:.1f} GiB, {tot_ev} events in {el/60:.1f} min", flush=True)
