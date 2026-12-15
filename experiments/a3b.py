#!/usr/bin/env python3
"""A3b (docs/A3b-PREREG.md): every candidate model that fits a 16 GB Mac vs Qwen3.5-4B on the inv5 hand labels.

  ./a3b.py --run [--base datasets]    # 3 Macs work through the model queue in parallel: (re)start qclassd on the
                                      # next model over SSH (mlx-lm downloads it if missing), score with a3.score
  ./a3b.py --run --via-load           # laptop-free: run ON mac1; models are swapped with qclassd's POST /load over the
                                      # LAN (no SSH; Mac-to-Mac SSH is gated), mac1's own server restarted locally if it dies
  ./a3b.py --eval [--base datasets]   # the pre-registered decision (Holm over the challengers that ran)

Same harness, prompt, menus (D, AB) and labels as A3 (a3.py). Results: datasets/invitationals5/a3_<name>.jsonl;
a model that cannot load or serve is recorded in a3b_status.json and reported as "did not run". No cloud calls."""
import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
import argparse, json, os, queue, subprocess, sys, threading, time, urllib.request
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
import a3
from r5 import ci, load_hand, wci
from stats_ci import auc, delong

REF = "qwen3.5-4b"  # A3's run, same harness
CANDIDATES = [  # (name, mlx-community repo), largest first so the long downloads start early
    ("gpt-oss-20b", "gpt-oss-20b-MXFP4-Q4"),
    ("gemma-4-26b-a4b-reap14b", "gemma-4-26B-A4B-it-OptiQ-4bit-REAP-14B"),
    ("ministral-3-14b", "Ministral-3-14B-Instruct-2512-4bit"),
    ("gemma-3-12b", "gemma-3-12b-it-4bit"),
    ("mimo-v2.6-distill-qwen-9b", "MiMo-V2.6-Distill-Qwen-9B-OptiQ-4bit"),
    ("gemma-4-e4b", "gemma-4-E4B-it-qat-4bit"),
    ("gemma-4-12b", "gemma-4-12B-it-4bit"),
    ("qwen3.5-9b", "Qwen3.5-9B-4bit"),
    ("deepseek-v4-pro-qwen3.5-9b", "DeepSeek-V4-Pro-Qwen3.5-9B-4bit"),
    ("ministral-3-8b", "Ministral-3-8B-Instruct-2512-4bit"),
    ("qwen3.5-4b-8bit", "Qwen3.5-4B-8bit"),
    ("qwen3-4b-2507", "Qwen3-4B-Instruct-2507-4bit"),
    ("nemotron-3-nano-4b", "NVIDIA-Nemotron-3-Nano-4B-4bit"),
]
MACS = [("mac1", "mac1.local", "mac1.local"), ("mac2", "mac2.local", "mac2.local"),
        ("mac3", "mac3.local", "mac3.local")]
START = ("pkill -f '[q]classd.py'; sleep 3; V=$HOME/.local/share/uv/tools/mlx-lm/bin; nohup env PATH=/opt/homebrew/bin:$PATH "
         "$V/python ~/qclassd.py mlx-community/{repo} 8097 0.0.0.0 >~/qclassd_{name}.log 2>&1 &")


def probe(url):
    try:
        return a3.ask(url, ["DNS 10.0.0.1 -> 10.0.0.2:53 query=example.com"], None, "D", timeout=120)["model"]
    except Exception:
        return None


def load_remote(url, repo):
    req = urllib.request.Request(url + "/load", json.dumps({"model": "mlx-community/" + repo}).encode(),
                                 {"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(req, timeout=3600))["model"]  # blocks through the download


def run(base, via_load=False):
    status_p = os.path.join(base, "invitationals5", "a3b_status.json")
    status = json.load(open(status_p)) if os.path.exists(status_p) else {}
    q = queue.Queue(); lock = threading.Lock()
    for c in CANDIDATES:
        if not os.path.exists(os.path.join(base, "invitationals5", f"a3_{c[0]}.jsonl")):
            q.put(c)

    def save(name, st):
        with lock:
            status[name] = st; json.dump(status, open(status_p, "w"), indent=1)
            print(f"[{time.strftime('%H:%M')}] {name}: {st}", flush=True)

    def worker(mac, ts_ip, lan_ip):
        url = f"http://{'127.0.0.1' if via_load and mac == 'mac1' else lan_ip}:8097"
        while True:
            try:
                name, repo = q.get_nowait()
            except queue.Empty:
                break
            save(name, f"starting on {mac}")
            if via_load:
                if mac == "mac1" and not probe(url):  # our own server is down: restart it locally on this model
                    subprocess.run(["bash", "-c", START.format(repo=repo, name=name)])
                    t0 = time.time()
                    while time.time() - t0 < 3600 and not probe(url):
                        time.sleep(20)
                t0 = time.time()
                while time.time() - t0 < 3600 and not probe(url):  # e.g. still downloading its first model
                    time.sleep(20)
                try:
                    served = load_remote(url, repo)
                except Exception as ex:
                    if not probe(url) and mac != "mac1":  # remote server died (out of memory?): give the model back
                        save(name, f"{mac} server down after loading it ({type(ex).__name__}); {mac} stops")
                        q.put((name, repo)); break
                    save(name, f"did not run on {mac}: load failed {type(ex).__name__} {str(ex)[:200]}"); continue
                try:
                    a3.score(base, url, name); save(name, f"scored on {mac} ({served})")
                except Exception as ex:
                    save(name, f"did not run on {mac}: scoring failed {type(ex).__name__} {str(ex)[:200]}")
                continue
            subprocess.run(["timeout", "60", "ssh", "-o", "BatchMode=yes", f"kaden@{ts_ip}",
                            START.format(repo=repo, name=name)], capture_output=True)
            t0 = time.time(); served = None
            while time.time() - t0 < 3600 and not served:  # includes the download
                time.sleep(20); served = probe(url)
                if not served:  # crashed (unsupported architecture, out of memory)? stop waiting early
                    r = subprocess.run(["timeout", "30", "ssh", "-o", "BatchMode=yes", f"kaden@{ts_ip}",
                                        f"pgrep -f '[q]classd.py' >/dev/null && echo up || tail -3 ~/qclassd_{name}.log"],
                                       capture_output=True, text=True).stdout.strip()
                    if r and r != "up":
                        save(name, f"did not run on {mac}: {r[-300:]}"); break
            if not served:
                if not status.get(name, "").startswith("did not run"):
                    save(name, f"did not run on {mac}: not serving after {time.time() - t0:.0f} s")
                continue
            try:
                a3.score(base, url, name); save(name, f"scored on {mac} ({served})")
            except Exception as ex:
                save(name, f"did not run on {mac}: scoring failed {type(ex).__name__} {str(ex)[:200]}")
        if via_load:  # stop the server when the queue is empty (frees the Mac)
            if mac == "mac1":
                subprocess.run(["pkill", "-f", "[q]classd.py"])
            return
        subprocess.run(["timeout", "30", "ssh", "-o", "BatchMode=yes", f"kaden@{ts_ip}", "pkill -f '[q]classd.py'"],
                       capture_output=True)

    ths = [threading.Thread(target=worker, args=m) for m in MACS]
    [t.start() for t in ths]; [t.join() for t in ths]
    print("A3B_RUN_DONE", flush=True)


def holm(ps):
    """Holm-adjusted p-values, same order as ps."""
    order = sorted(range(len(ps)), key=lambda i: ps[i]); adj = [0.0] * len(ps); run_max = 0.0
    for k, i in enumerate(order):
        run_max = max(run_max, min(1.0, (len(ps) - k) * ps[i])); adj[i] = run_max
    return adj


def evaluate(base):
    hand = load_hand(base)
    sigs = [h[0] for h in hand]; y = [h[3] for h in hand]; w = [h[6] for h in hand]
    http = [h[1] == "HTTP" for h in hand]; cloud = [h[5] if h[5] is not None else 0.5 for h in hand]
    status_p = os.path.join(base, "invitationals5", "a3b_status.json")
    status = json.load(open(status_p)) if os.path.exists(status_p) else {}

    def sub(s, keep):
        return auc([v for v, t, k in zip(s, y, keep) if t and k], [v for v, t, k in zip(s, y, keep) if not t and k])

    best = {}
    print(f"== A3b on the inv5 hand labels: {len(y)} signatures, {sum(y)} malicious (non-HTTP {sum(not h for h in http)}) ==\n")
    print(f"  {'model':<28}{'menu':<5}{'cov':>5}  {'sample AUC':<22}{'whole-day AUC':<22}{'non-HTTP':>9}{'HTTP':>7}{'s/sig':>7}")
    for name in [REF] + [c[0] for c in CANDIDATES]:
        p = os.path.join(base, "invitationals5", f"a3_{name}.jsonl")
        if not os.path.exists(p):
            print(f"  {name:<28}did not run — {status.get(name, 'no result')[:90]}"); continue
        rows = [json.loads(l) for l in open(p)]; meta = rows[0]["_meta"]; d = {r["sig"]: r for r in rows[1:]}
        valid = {}
        for mn in a3.MENUS:
            cov = sum(d[s]["cov_" + mn] for s in sigs) / len(sigs)
            if cov >= 0.8:
                valid[mn] = ([d[s][mn] for s in sigs], cov)
        if not valid:
            covs = ", ".join(f"{mn} {sum(d[s]['cov_' + mn] for s in sigs) / len(sigs):.2f}" for mn in a3.MENUS)
            print(f"  {name:<28}INVALID (coverage < 0.8: {covs})"); continue
        mn = max(valid, key=lambda m: delong(y, valid[m][0], valid[m][0])[0]); s, cov = valid[mn]
        best[name] = (mn, s, meta["s_per_sig_3asks"])
        print(f"  {name:<28}{mn:<5}{cov:>5.2f}  {ci(y, s):<22}{wci(y, s, w):<22}{sub(s, [not h for h in http]):>9.3f}"
              f"{sub(s, http):>7.3f}{meta['s_per_sig_3asks']:>7.2f}")
    print(f"  {'cloud (DeepSeek-Flash)':<28}{'':<5}{'':>5}  {ci(y, cloud):<22}{wci(y, cloud, w):<22}"
          f"{sub(cloud, [not h for h in http]):>9.3f}{sub(cloud, http):>7.3f}")
    if REF not in best:
        print("reference missing"); return 1
    ch = [n for n in best if n != REF]; ref_s, ref_t = best[REF][1], best[REF][2]
    res = {n: delong(y, ref_s, best[n][1]) for n in ch}  # (auc_ref, auc_n, z, p)
    adj = dict(zip(ch, holm([res[n][3] for n in ch]))) if ch else {}
    print(f"\n  PRIMARY: each challenger's best menu − {REF} {best[REF][0]} (paired DeLong, Holm over {len(ch)} challengers)")
    winners = []
    for n in sorted(ch, key=lambda n: -res[n][1]):
        a_r, a_n, _, p = res[n]; fast = best[n][2] <= 3 * ref_t
        win = a_n > a_r and adj[n] < 0.05
        if win and fast:
            winners.append(n)
        print(f"    {n:<28}{a_n:.3f} − {a_r:.3f} = {a_n - a_r:+.3f}   p {p:.3f}  Holm {adj[n]:.3f}"
              f"{'   speed ' + format(best[n][2] / ref_t, '.1f') + 'x' + ('' if fast else ' (too slow)')}"
              f"{'   <- beats ' + REF if win else ''}")
    if winners:
        top = max(winners, key=lambda n: res[n][1])
        print(f"\n  decision: ADOPT {top} as the first tier candidate (confirm on another event before replacing production)")
    else:
        print(f"\n  decision: keep {REF} (no challenger beats it after Holm at <= 3x its time)")
    print("\n  secondary: non-HTTP AUC, each challenger vs the reference (unadjusted, descriptive)")
    nh = [i for i, h in enumerate(http) if not h]
    for n in sorted(ch, key=lambda n: -sub(best[n][1], [not h for h in http])):
        a_r, a_n, _, p = delong([y[i] for i in nh], [ref_s[i] for i in nh], [best[n][1][i] for i in nh])
        print(f"    {n:<28}{a_n:.3f} vs {a_r:.3f}  p {p:.3f}")
    return 0


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--base", default=os.path.join(HERE, "datasets"))
    ap.add_argument("--run", action="store_true"); ap.add_argument("--eval", action="store_true")
    ap.add_argument("--via-load", action="store_true")
    a = ap.parse_args()
    return run(a.base, a.via_load) if a.run else evaluate(a.base)


if __name__ == "__main__":
    sys.exit(main())
