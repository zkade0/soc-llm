# AD — Active Directory attacks in the Zeek logs (2026-11-16)

Pre-registration: [AD-PREREG.md](AD-PREREG.md) (commit `598f22e`, before any source was looked at). Raw output:
[AD-RESULTS.txt](AD-RESULTS.txt). Code: `ad_detect.py` (scan on each Mac's share of `dce_rpc` / `kerberos` /
`smb_mapping` logs, merged on the laptop).

## Result: red's whole AD playbook is in the logs, in every event — and much of it from addresses nobody had flagged

| event | flagged (src, dst, kind) | sources | known red (netmap) | what |
|---|---|---|---|---|
| quals | 33 | 7 | 2 | DCSync, ZeroLogon attempts, WMI exec |
| inv2 | 258 | 15 | 7 | **ZeroLogon exploited** (91 DCs), DCSync, 1 RC4 ticket |
| inv3 | 122 | 6 | 3 | **ZeroLogon exploited** (48), DCSync, admin shares, remote exec |
| inv4 | 98 | 58 | 55 | DCSync from red's rotating addresses; 1 PetitPotam |
| inv5 | 80 | 27 | 1 | **ZeroLogon exploited** (14), DCSync |
| inv6 | 49 | 26 | 1 | DCSync, remote exec, ZeroLogon attempt |

**Criterion met:** no flag traces to the scoring engine; every flagged source is known red or behaves as red.
Kerberoasting: one RC4 ticket in the whole season (inv2) — red's tooling used AES.

## The inv5 campaign, decoded

About 20 sources that netmap called "normal" (some "scoring-engine?") each made ~34 DCSync calls to one domain
controller. They all start at 17:35–17:36 and stop ~00:30; they authenticate over NTLM as **`MILK$` — the domain
controller's own machine account** (domain `udderstrength.gym`) — and as `Administrator`, and run PowerShell remoting
through **`Python PSRP Client`**. That is the textbook chain: **ZeroLogon** empties the DC's machine password →
authenticate as the DC → **DCSync** every hash → Administrator's hash → remote PowerShell. One red operation spread
over rotating source addresses.

## What this says

1. **AD logs catch red that behaviour profiles miss — and that the scoring-engine rule would whitewash.** Red's
   rotating hosts sweep many teams with completed connections, so the profile rule calls some "scoring-engine?".
   Protocol-level evidence (DCSync, ZeroLogon) overrides that.
2. **inv5's hand labels survive the check:** none of the 40 sweeps flipped to "scoring engine" involve an AD-attack
   source; the 7 hand labels that do involve one are all malicious.
3. **netmap's red list is incomplete** (inv5: 1 of 27 AD-attack sources; inv6: 1 of 26) — these detectors should
   feed it, and the label model (R2), and the model's facts.

## Caveats

- Only traffic crossing into a team is visible; a DCSync from a host inside the team would not appear.
- "ZeroLogon exploited" = >= 50 authenticate attempts plus a password-set from the same source to the same DC; the
  log does not show whether the reset succeeded.
