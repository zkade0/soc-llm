# Plan: v8 = richer sensing + label-free learning + calibrated, behavior-first triage

**Next phase, to start after the 2026-11-05 presentation.** Written 2026-11-03; criteria are frozen now (same
discipline as docs/V7-PLAN.md), deviations go at the bottom with a time. Nothing here touches the baseline before
the talk — the deck, the five-event results and inv6 stay frozen for Wednesday.

## Where we are (the v7 baseline this builds on)

- **Six events** ingested + analysed: quals + invitationals 2-6 (inv6 lands post-ingest). ~4.4 TB of wire traffic.
- **Local 4B** one-token classifier (Qwen3.5-4B, debiased) scores every signature; **cloud DeepSeek-Flash** silver
  labels sampled per event; **behavioural profiling** (flow_profile -> ~200 rich per-entity units) catches every
  known actor for pennies.
- **v7 already in place:** jitter-tolerant beacons (beacon.py steady-rate test, 94.8% at max jitter) and
  detect_net.py for any-day team detection.
- **Findings that drive this plan:** per-signature triage explodes under web brute-forcing (quals 1.8M / inv3 4.5M
  signatures) and is the wrong unit; the adversary's *tradecraft* recurs across events while its IPs do not; naive
  day-context enrichment HURT the 4B (AUC 0.872 -> 0.856). See docs/IMPROVEMENTS.md.

## Guiding principles (frozen)

1. **Measure every change against trusted answers** — the corrected inv5 hand labels (199 events) *plus* labels that
   are known by construction (planted attacks, competition-defined hosts; Part R). No change ships on vibes. Hand
   labels are not treated as gold: 40 of the original 89 "malicious" inv5 labels were wrong (docs/LABELING.md).
2. **Keep the baseline comparable.** Any sensing change that adds signal is paired with a re-ingest of inv5 (and the
   other events) so cross-event numbers stay apples-to-apples.
3. **Rank, don't threshold** until the scores are calibrated (A1). Scores today are uncalibrated.
4. **Fewer, richer units beat more calls.** Default toward behavioural entities over per-signature events.
5. **Context only helps as the right abstraction.** A behavioural summary, not a raw day-context dump (which we
   measured hurting). Any context feature must beat the no-context baseline on inv5 or it is dropped.

---

## Part S — Sensing (pre-AI). The ceiling on what the AI can see.

**S1. Suricata second sensor (highest priority).** `suricata-run` is not installed, so there are **no ALERT
events** at all; red evidence leans on attack-tool UA + Zeek notice.log only. *Do:* `brew install suricata`, restore
the `suricata-run` wrapper + ET Open ruleset, wire HOME_NET from comp.json (G2), re-ingest inv5.
*Criteria:* ALERT events appear; the scoring-engine rule's precision on inv5 does not drop (ideally rises — Suricata
should catch scanners the "no red evidence" test currently mislabels as benign); no net AUC regression on the 4B.

**S2. Signature coarsening for brute-force.** The HTTP signature `["HTTP", method, path, UA]` mints a new unit per
URL, so content-discovery scanners (feroxbuster, dirbuster) explode the count. *Do:* when the UA is a known scan tool
OR a (method, UA, host) group's path cardinality is high, collapse the path to a template in `events_lib.py`.
*Criteria:* quals/inv3 distinct signatures drop to the same order as inv2/inv5 (tens of thousands, not millions);
event coverage of the classified set rises toward the others' >90%; no known actor is lost.

**S3. JA4 / ja4ssh fingerprints.** `events_lib.py` already consumes `recs["ja4ssh"]` (no-ops today). *Do:* install
the FoxIO JA4 zkg package, `@load` in ingest.zeek. *Criteria:* SSH/TLS events carry a client/session fingerprint;
at least one red-team tool is identifiable by JA4 across >=2 events (feeds the cross-event tradecraft story — these
survive re-addressing).

**S4. YARA rule hits.** Files are already extracted + SHA256'd; `_RULES` is None (no ruleset). *Do:*
`pip install yara-python`, compile a webshell/malware ruleset to `yara/rules.bin`. *Criteria:* at least one dropped
binary/webshell in inv5/inv6 flags; hits become a new red-evidence signal for netmap + the scoring rule.

**S5. Use captured-but-unused logs.** `known_services.log` / `software.log` are produced and discarded. *Do:* feed
`known_services` into netmap role inference (serves vs scans) and `software` into an asset inventory + version-based
vuln hints. *Criteria:* netmap role accuracy on inv5's known hosts improves or holds; asset table produced per event.

**S6. Richer behavioural features in flow_profile.** The profile is the unit the AI reasons over. *Do:* add DNS-query
entropy (tunnelling), TLS SNI patterns, beacon-period confidence, and egress directionality-over-time to the per-
source profile. *Criteria:* the behavioural labels separate the inv5 known actors at least as cleanly as today, and
the new features are non-redundant (add discriminative power on the inv5 set).

---

## Part A — AI triage. Make the existing output trustworthy, then do more with less.

**A1. Calibrate the 4B (cheap, high ROI).** Scores are uncalibrated and the model hedges — the 0.3-0.7 band is
**15.6%** of signatures (the expensive reviewer lever). *Do:* fit temperature / Platt / isotonic on the inv5 labels
(`calibrate.py`), apply at scoring time. *Criteria:* reliability curve near-diagonal on a held-out inv5 split; the
uncertain band shrinks materially (target < 8%) with no AUC loss — directly cutting reviewer cost.

**A2. Behaviour-over-profiles as the primary path.** This session proved per-signature triage is the wrong unit.
*Do:* make `profile_triage.py` (entity profile + content highlights) the default LLM input instead of lone events;
the per-signature pass becomes a cheap pre-filter. *Criteria:* catches every known inv5 actor at <= today's cost,
with fewer total LLM calls than the per-signature path.

**A3. Security-tuned model bake-off.** The bake-off already pulled `foundation-sec-8b`. *Do:* one clean head-to-head
vs Qwen3.5-4B on the inv5 labels, one-token method, same prompt. *Criteria:* keep whichever wins AUC at equal
latency; document the delta either way.

**A4. Ship the cascade / hybrid tier for real.** Local 4B triages everything; the (now-calibrated) uncertain band +
top-N go to the cloud adjudicator. *Do:* wire the two tiers into one `review.py` flow with a cost budget. *Criteria:*
matches full-cloud AUC on inv5 within noise at a fraction of the calls; cost reported by `cost_report.py`.

**A5. Context done right (only if it beats baseline).** Raw day-context hurt (AUC 0.872 -> 0.856). *Do:* retry with a
*behavioural-summary* context (the entity's profile label, not a raw event dump) and with source-context lift
(`p_context`) gated more tightly. *Criteria:* must beat the no-context inv5 AUC or it is dropped and logged here.

---

## Part R — Label-free learning (the big model teaches the small one)

**Why.** Nothing in the pipeline is *trained* on labels — the 4B and the cloud model are prompted cold, and the
behavioural rules are hand-set. What depends on labels is *measuring* accuracy: one hand-labelled day (inv5, 199
events) and the cloud model as a stand-in answer key everywhere else. Hand labels are also unreliable (40 of 89 were
wrong) and do not scale to a season, let alone a SOC. So the next phase removes hand labelling from both training
and evaluation: a strong teacher plus several independent noisy signals train the local model, and accuracy is
checked against answers that are **known by construction**, not judged by a person.

**R1. Distillation: cloud teacher -> local student.** The cloud reasoning model analyses each behavioural profile (and
a sample of signatures) with a short rationale; its verdicts become training labels for (a) a small interpretable
classifier over flow_profile features and (b) optionally a LoRA fine-tune of the 4B. *Criteria:* in leave-one-event-
out tests the student reaches the teacher's AUC within 0.03 on the held-out event, beats the untrained 4B on the R4
planted-attack set, and runs fully offline. **Caveat built in:** a student inherits its teacher's mistakes (the cloud
scored 0.87, not 1.0, vs the corrected inv5 labels), which is why R2 and R4 exist.

**R2. Weak supervision: independent signals vote.** Labelling functions — scoring-engine rule, attack-tool user-agent,
Suricata alerts (S1), jitter-tolerant beacon (beacon.py), netmap red/C2 evidence, the cloud verdict — are combined by
a label model (Snorkel-style) that learns each function's reliability from their agreements. *Criteria:* the label
model's accuracy on R4 + inv5 labels beats every single labelling function, including the cloud alone.

**R3. Unsupervised baseline: learn "normal".** Isolation forest / per-role deviation from each host's usual behaviour,
no labels at all. *Criteria:* reported next to R1/R2 with precision at a realistic attack rate (base-rate honest);
directly comparable to DNS-only anomaly-detection work.

**R4. Evaluation with labels known by construction.** Extend the beacon jitter-injection harness (V7 J2, 94.8% at max
jitter) to plant known scans, brute force, exfiltration and floods into real background traffic; add competition-
defined facts (scoring-engine addresses; red-team infrastructure ranges if WRCCDC organisers will share them).
*Criteria:* per-attack-type recall and precision with bootstrap confidence intervals; every planted event is a
guaranteed label.

**R5. Baselines and error bars.** Compare against Suricata ET rules alone, a random forest on the same features, and
the hand-set rules; leave-one-event-out across all six events; bootstrap CIs on every headline metric and DeLong tests
for model-vs-model AUC claims. *Criteria:* every reported number has a CI, and each LLM claim either holds against the
best baseline or is reported as not holding.

---

## Part G — Generalization (the research upgrade)

**G1. Cross-year validation (2024 / 2025).** The archive has 2012-2026. 2024/2025 are the safe targets (likely same
addressing era). *Do:* run `detect_net.py` to confirm the team scheme, ingest a couple of events per year, test
whether the scoring-engine rule, the behavioural archetypes, and the 4B's judgment hold on *different teams and a
different scenario*. *Criteria:* report AUC-vs-cloud and archetype recurrence per year; the claim upgrades from
"generalises across one season" to "across seasons."

**G2. A reproducible benchmark + open toolkit.** Package the labelled-ish multi-event set + the pipeline + the cost
model as a citable artifact (tech report / poster). *Criteria:* a one-command reproduce from `datasets/` + a short
write-up; the multiview dashboard hosted.

---

## Sequencing (post-2026-11-05)

- **Wave 1 — trustworthy measurement first:** R4 planted-attack evaluation and R5 baselines + error bars (everything
  else is judged against them), then A1 calibration, S2 signature coarsening, S1 Suricata.
- **Wave 2 — learn without hand labels:** R1 distillation (cloud teacher -> local student), R2 weak supervision, R3
  unsupervised baseline; richer signal from S3 JA4, S4 YARA, S5 unused logs, S6 features; then A2 behaviour-first
  and A4 cascade on the richer inputs.
- **Wave 3 — the research upgrade:** A3 model bake-off, G1 cross-year, G2 benchmark/write-up.

## Deviations (append with a time as reality intervenes)

- 2026-11-03: S1/R5 Suricata scope limited to inv4 + inv5 (their pcaps are still on the Macs); the other four events
  would need ~1.5 TB re-downloaded. Suricata-baseline claims are therefore two-event claims.
- 2026-11-04: R4 measured on all six events — [R4-RESULTS.md](R4-RESULTS.md). Conn-level only (no planted Zeek
  notices / HTTP / SSH logs), so Zeek's own brute-force and SQLi notices are not exercised. Finding that reshapes
  later items: the 4B adds no discrimination on CONN summaries, so R5 measures the 4B on content events.
- 2026-11-04: R5 per-signature baselines + CIs + DeLong — [R5-RESULTS.md](R5-RESULTS.md). Logistic regression used
  instead of a random forest (stdlib-only). Suricata-alone baseline deferred to after S1 (inv4 + inv5).
- 2026-11-04: A1 — [A1-RESULTS.md](A1-RESULTS.md). Weighted Platt chosen (isotonic loses AUC). Band < 8 % met on 5/6
  events (inv4 26.7 %); reliability is fixed only at the ends — the raw score is out of order in 0.7-0.9, which no
  monotone calibrator can fix. Wired in as opt-in `day_classify.py --calibration`.
- 2026-11-04: S2 — [S2-RESULTS.md](S2-RESULTS.md). Coarsening is applied post-hoc in `day_classify.py --coarsen`
  (no re-ingest needed) rather than inside per-window event extraction, because the > 500-path test is day-wide.
- 2026-11-04: S1 runs on **inv5 only**: inv4's pcaps are gone (3 files / 1.3 GB left on the Macs, not ~450 GB), so
  inv4 would need a re-download, which Kaden ruled out. The Suricata-alone baseline is a one-event result. Suricata
  8.0.8 + ET Open (53,285 rules) via Homebrew; decoder checksum rules disabled (capture offload, 53k false alerts per
  file); HOME_NET = 10.100.0.0/16 (red is also on 10.x). Re-ingest writes to ~/v8/invitationals5 only.
- 2026-11-04: S1 measured — [S1-RESULTS.md](S1-RESULTS.md). Suricata alerts must NOT count as red evidence in the
  scoring-engine rule (100 % -> 0 % on the 40 labelled sweeps: the scoring engine trips ET SCAN rules). Suricata
  alone ties the 4B on hand labels; no 4B regression. Wave 1 complete.
- 2026-11-04: Wave 2 started (worktree ../mac-cluster-v8). R3 — [R3-RESULTS.md](R3-RESULTS.md): a stdlib isolation
  forest matches the rules at equal alarm volume (+9.2 % [-3.4, +21.1]); possible gain on hidden attacks (post-hoc
  slice, to retest). Isolation forest instead of scikit-learn's to stay stdlib-only. R1's teacher labelling is
  prepared by r1_prepare.py; the cloud calls are run by Kaden (gated).
- 2026-11-04: R1 teacher's first run (profile_triage.py --score) returned exactly 0.5 for 137 of 316 quals profiles
  — its no-SCORE fallback (1,200-token budget). Stopped; r1_teacher.py re-asks with 4,000/8,000 tokens and records
  no-answers as null. Same fallback found in the season's silver labels (234 / 2,695): see the R5 addendum.
- 2026-11-04: R1 — [R1-RESULTS.md](R1-RESULTS.md). Distillation works (student 71 % vs teacher 78 % on planted
  attacks) but the teacher over-alarms on profiles (37 % of ordinary hosts), so at a fixed budget the student loses to
  the rules (-11.9 %). Student is a logistic regression (stdlib), not a LoRA; the untrained-4B-on-profiles comparison
  is not yet run.
- 2026-11-04: R2 — [R2-RESULTS.md](R2-RESULTS.md). Dawid-Skene label model beats the cloud alone (+21 %) and majority
  vote at equal alarm rate; ties the rules; complementary (better on hidden, worse on fresh attacks). The tool LF is
  inverted (curl / python-requests in profile_triage's list); left as is and reported.
- 2026-11-04: R2b — [R2b-RESULTS.md](R2b-RESULTS.md). Pre-registered primary (interleave >= rules) NOT supported
  (-6.7 % [-20, +7]). Secondary: label model without the beacon LF beats the rules +10.4 % [+2.1, +19.5] on fresh
  seeds; to confirm once more before headlining.
- 2026-11-04: R2c — [R2c-RESULTS.md](R2c-RESULTS.md). Primary (no-beacon LM > rules) NOT supported on seeds 200-209
  (+4.5 % [-4.2, +12.8]); parity with a positive trend. Replicated three times: LM > cloud alone, LM > majority vote;
  twice: dropping the beacon LF helps. Interleave significantly worse than the rules.
- 2026-11-04: W1 (Kaden's idea: analyze an hour at once) — [W1-RESULTS.md](W1-RESULTS.md). Pre-registered claim
  supported: ordinary hosts flagged 37 % -> 15 %, recall 81 % -> 73 % (paired -7.1 %, n.s.). Costs more tokens per
  call (most needed 32k). Ran on mac1 in screen; .env copied there with Kaden's OK.

- 2026-11-14: A4 cascade — [A4-RESULTS.md](A4-RESULTS.md). Criterion NOT met: within noise of the cloud only at a
  30 % budget (bar 20 %). At 5 %: AUC 0.758 -> 0.824 (+0.065 vs the 4B, p = 0.004) for 3,816 calls; the 4B's
  remaining errors are confident, not near 0.5. No new calls (R5 set B). Recommended default budget 5 %.
- 2026-11-14: A2 behaviour-first triage — [A2-RESULTS.md](A2-RESULTS.md). Criterion met on inv5: 5/5 red sources
  queued and flagged with 344 calls (vs 70,691 per signature). Queue triggers were tuned on queue coverage before
  the calls (stated in the pre-registration; rank-based 4B cut, attack-tool trigger). Other events: queue only.
- 2026-11-15: W2 — [W2-RESULTS.md](W2-RESULTS.md). Primary (LM + hour > rules) NOT supported (+10.8 % [-0.8, +22.9]);
  the hour voter adds +0.9 % to the label model. W1's "fewer ordinary hosts flagged" replicates (19 % vs 37 %).
  Run on mac1: Homebrew python (TLS), retry/backoff after a ~2 h API outage, timeout 300 -> 900 s.
- 2026-11-14: the Macs moved to Wi-Fi only (NoNet; Ethernet unplugged). New LAN IPs in CLAUDE.md.
- 2026-11-15: A3 — [A3-RESULTS.md](A3-RESULTS.md). Foundation-Sec-8B loses to Qwen3.5-4B on the hand labels
  (AUC 0.645 vs 0.761, DeLong p = 0.001) and is slower: Qwen stays. Only Foundation-Sec was tested (the plan's
  candidate). Post hoc: both local models are at chance on non-HTTP events (AUC ~0.5) where the cloud gets 0.81 from the
  same text — the gap is model capability on non-HTTP events.
- 2026-11-15: A3b — [A3b-RESULTS.md](A3b-RESULTS.md). 12 valid challengers (Gemma-4 12B / E4B / 26B-REAP, Qwen3.5-9B,
  distills, Ministral-3, Nemotron, ...) vs the 4B: none wins after Holm (best +0.034, n.s.); five significantly worse.
  All locals at chance on non-HTTP (cloud 0.81): the gap is reasoning, not model. Ran on mac1 (laptop-free).
- 2026-11-15: A3c — [A3c-RESULTS.md](A3c-RESULTS.md). Primary supported: 4B with the cloud's prompt + brief reasoning
  0.834 vs 0.761 (p = 0.021), within noise of the cloud. The effect is the prompt: one-token 4B + the cloud's context
  paragraph = 0.831, non-HTTP 0.518 -> 0.802 (cloud 0.810); reasoning adds nothing, the 9B is worse. Gemma-4-12B
  could not be served (404). To confirm before changing production's question.
- 2026-11-15: A3d — [A3d-RESULTS.md](A3d-RESULTS.md). A3c's context prompt does NOT replicate vs the cloud on the
  other five events (pooled 0.916 -> 0.915, p = 0.96; 2 of 5 events up). There the 4B is already 0.82-0.91 on
  non-HTTP: the "chance on non-HTTP" gap was specific to inv5's scoring-engine-heavy hand labels. Production's
  question unchanged.
- 2026-11-16: PIVOT — [PIVOT-RESULTS.md](PIVOT-RESULTS.md). zones.py makes "defended" configurable per network.
  Planted pivots with a visible entry caught 82 % (cross-team 100 %), 0 of 3,332 real hosts flagged — but WRCCDC's
  captures hold almost no east-west traffic (46-748 internal pairs per event), so a real in-team pivot would mostly
  be invisible. Scans ran on the Macs (each holds a share of every event's conn.logs) and were merged.
- 2026-11-16: HOSTOS — [HOSTOS-RESULTS.md](HOSTOS-RESULTS.md). Passive typing of 80-99 % of defended hosts
  (Windows / Linux). Wrong-OS flags on 0-1.7 % of hosts, all benign blue-team tooling (Tailscale, Sysinternals,
  Git-for-Windows ssh, Windows curl). Lesson: allow-list normal tooling; remote-access software is its own fact.
- 2026-11-16: inv4 pcap re-download started then stopped (archive.wrccdc.org returning 521; Kaden: don't load their
  server). Deep pcap work (JA4, TCP/IP fingerprints, YARA, Suricata) stays inv5-only; `scripts/fetch_pcaps.sh` is
  kept for later. Nothing was downloaded.
- 2026-11-16: AD — [AD-RESULTS.md](AD-RESULTS.md). Zeek's dce_rpc / kerberos / smb logs show red's AD playbook in all
  six events (DCSync everywhere; ZeroLogon exploited in inv2 / inv3 / inv5; PetitPotam, WMI exec, admin shares). Many
  sources were not in netmap's red list (inv5: 26 of 27) and some looked like the scoring engine by behaviour; inv5's
  campaign authenticates as the DC's machine account after ZeroLogon. inv5 hand labels consistent with it.
- 2026-11-16: inv5 attack timeline dashboard (https://claude.ai/artifact/JfzcS5aXcVTQnzSRpkszgi; page source
  `dashboards/inv5_timeline.html`, data from `inv5_timeline.py`). Red re-ran DCSync on each domain controller in
  repeated rounds (up to 8 per DC) rather than dumping once; ZeroLogon resets came later (19:39, then 11 DCs at 21:16).
- 2026-11-16: A5 — [A5-RESULTS.md](A5-RESULTS.md). Verified facts: primary +0.046 (p = 0.098, not supported); non-HTTP
  0.48 -> 0.62 (p = 0.002); pooled agreement with the cloud on five events +0.024 (p < 0.0001, cloud saw no facts).
  Facts + context 0.843 on inv5 but drifts from the cloud elsewhere. Direction / host type add nothing.
- 2026-11-16 (evening): DEEP (docs/DEEP-PREREG.md, DEEP-RESULTS.md). inv5 deep Zeek pass on the Macs (JA4+, TCP/IP
  fingerprints, files for YARA): TCP/IP typing agrees with banners on 85 % and is right on the 40 disagreements
  (`.98` = Ubuntu + Samba AD, `.17` = Windows); S3 JA4 finds the imix Linux implant on 53 + 23 Linux hosts (only toward
  the C2) — ">= 2 events" untestable (inv5-only pcaps); S4 met (mimikatz, imix, 2 Linux scripts); S5 asset table;
  S6 not met (+S6 0.644 vs 0.675). A6: deep facts FX − FH +0.030, p = 0.09 (not supported); non-HTTP 0.62 → 0.72,
  p = 0.02. R1 (LoRA) skipped by Kaden's call; G1 only if time. G2 started: `soc_pcap.py` runs on any pcap with a
  `--defended` range — malware-traffic-analysis dev capture: 3 HIGH = the 3 answer-key C2 IPs; held-out Lumma: rules
  miss, local 4B ranks the C2 check-in 10 / 111.
- 2026-11-16 (night): AD-FEED (AD-FEED.md): netmap misses 69 / 139 AD attackers season-wide; the scoring-engine rule
  clears 24; corrected netmaps in datasets/v8/ad_feed/; R2 + ad LF +0.002 (n.s.; 3 labelled AD sources). G2: write-up
  docs/G2-TOOLKIT.md; `scripts/reproduce.sh` re-derives 18 offline results from datasets/ (all numbers match);
  `soc_pcap.py` tested on malware-traffic-analysis and IoMT (medical) captures. Hosting the multiview dashboard not done.
  Still open: S5 known_services -> netmap roles; A6 non-pcap facts on the five other events; G1.
- 2026-11-17: G1 (G1-RESULTS.md) on small polite samples (2024-02-17 21 captures, 2025-02-08 14; one VM host): 4B vs
  cloud 0.773 / 0.735 — just below 2026's 0.79–0.99, criterion not met; scans recur, beacons absent in the samples.
  The 2024–25 captures sit inside the team firewall (192.168.220.0/24, zones/wrccdc_vmhost.json): 29 % of 2025's flows
  are east-west. A6b (non-pcap deep facts on five events) not supported. Deck updated with v8 (31 slides, ~24 min for
  a 30-minute slot); notes doc + glossary rebuilt (node on mac1: `brew install node`).
