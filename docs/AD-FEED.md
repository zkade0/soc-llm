# AD-FEED — AD detections back into netmap, the scoring-engine rule and R2 (2026-11-16)

## Pre-registration (written before `ad_feed.py` was run)
AD-RESULTS found netmap's red list misses most AD-attack sources (inv5 1 / 27, inv6 1 / 26) and the profile rule
calls some of them "scoring-engine?". AD-attack source = DCSync, ZeroLogon-style reset, >= 50 Netlogon authenticate
attempts to one DC, remote exec, coercion or RC4 Kerberos (observed protocol calls).
1. **netmap**: count AD sources netmap already calls red / c2 vs missed, per event; write a netmap with the missed
   ones added as red (evidence `ad:<kind>`) to datasets/v8/ad_feed/ (originals untouched). Descriptive.
2. **scoring-engine rule**: count AD sources the profile rule labels "scoring-engine?" per event. Any > 0 = the rule
   whitewashes red; fix = AD evidence overrides the label. Descriptive.
3. **R2**: Dawid-Skene with a 7th LF `ad` (1 if AD-attack source, else abstain) vs the six-LF model, both fitted
   unlabelled on R2's host samples; scored on inv5's hand-labelled sources (malicious if any label is). Primary:
   + ad − six-LF AUC, paired DeLong, supported if > 0 and p < 0.05. Known: few hand-labelled sources are AD sources
   (AD-RESULTS: 7 hand labels involve one), so power is low; planted attacks (R2's usual test) carry no AD calls, so
   the ad LF abstains on all of them and that test cannot move.

## Results
(raw: AD-FEED.txt)
1. **netmap misses half of red's AD attackers season-wide: 69 of 139** (quals 5 / 7, inv2 8 / 15, inv3 3 / 6, inv4 2 / 58,
   inv5 26 / 27, inv6 25 / 26). Every missed one sits in a collapsed node (scoring / other / red-rotating). Corrected
   maps: datasets/v8/ad_feed/<event>_netmap.json (the missed sources added as red, evidence `ad:<kind>`).
2. **The scoring-engine rule whitewashes 24 AD attackers** (labels them "scoring-engine?"): inv4 16, inv2 6, quals 1,
   inv5 1 (inv3, inv6 0). Most others are "normal" (inv4 39, inv5 20) — they sweep few teams, so the profile sees
   nothing. Rule fix: protocol-level AD evidence overrides any profile label (the A6 facts already state it to the 4B).
3. **R2 + ad LF: 0.649 -> 0.652 (+0.002, p = 0.22) — not supported.** Only 3 of the 107 hand-labelled inv5 sources
   are AD sources, as expected (low power). The label model learned the LF as precise (says 1 for 4.0 % of
   malicious, 0.19 % of benign hosts).
Reading: the AD detectors matter for *coverage* — they name 69 red hosts nothing else in the pipeline calls red, and
stop 24 being cleared as the scoring engine — not for the hand-label AUC, which barely contains them.
