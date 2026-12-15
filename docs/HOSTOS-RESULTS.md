# HOSTOS — what each defended machine is, and behaviour that doesn't fit it (2026-11-16)

Pre-registration: [HOSTOS-PREREG.md](HOSTOS-PREREG.md) (commit `521fa6e`, before any run). Raw output:
[HOSTOS-RESULTS.txt](HOSTOS-RESULTS.txt). Code: `host_os.py` (ran on mac2 / mac3 over 32 M events, six events).

## Result: criterion met; every flag explained — none were red

| event | defended hosts | typed | Windows / Linux | mismatch flagged |
|---|---|---|---|---|
| quals | 414 | 412 | 130 / 282 | 7 (1.7 %) |
| inv2 | 335 | 332 | 103 / 229 | 0 |
| inv3 | 402 | 399 | 178 / 221 | 6 (1.5 %) |
| inv4 | 609 | 486 | 263 / 223 | 6 (1.0 %) |
| inv5 | 269 | 262 | 94 / 168 | 1 (0.4 %) |
| inv6 | 527 | 516 | 186 / 330 | 2 (0.4 %) |

Planted wrong-OS activity: 120 / 120 (plumbing check, as pre-registered).

**Every real flag, explained** (ASN = offline owner lookup):

| flag | explanation |
|---|---|
| Windows boxes with `Go-http-client` to NetActuate / Amazon IPs (inv3, inv4: 6 hosts) | **Tailscale** client — `controlplane.tailscale.com/ts2021` + `generate_204` probes to its relay (DERP) servers. Blue teams installed a VPN on Windows servers. |
| Windows `curl` → `live.sysinternals.com/procexp.exe` | blue team downloading Process Explorer |
| Windows SSH client `OpenSSH_10.0p2` → GitHub (quals, 2 hosts) | Git for Windows ships its own (MSYS) OpenSSH |
| Windows `curl` / `python-requests` to Microsoft / Fastly / others | Windows has shipped `curl.exe` since 2018 — weak evidence on its own |
| inv5 10.100.114.98 typed Windows *and* an Ubuntu SSH banner | two machines behind one address (port forward) or WSL — a typing conflict |

## What this says

1. **Passive typing works:** 80–99 % of defended hosts get an OS from evidence that crosses the capture point
   (server banners, OS update traffic, Windows services answering the scoring engine).
2. **The mismatch rule is too literal** (post hoc, for a v2): allow-list normal Windows tooling (Git's ssh, built-in
   curl); flag *conflicting* typing evidence separately.
3. **"Remote-access software installed" is a fact worth having on its own** — Tailscale here, ZeroTier seen while
   labelling inv4. Red teams use these for persistence; on a defended box a human should look either way.
4. As with PIVOT, the in-team behaviour that would be most damning (a Linux box doing NTLM to the DC) crosses no
   capture point in WRCCDC — the rule is ready for a network with internal sensors.
