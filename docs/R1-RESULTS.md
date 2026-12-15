# R1 — distillation: cloud teacher → small offline student (2026-11-04)

V8-PLAN.md R1. Teacher labels: `r1_teacher.py` (DeepSeek-Flash on 2,478 behavioural profiles — every host the rules
alarm on plus 300 random others per event — and on 299 R4 planted attacks). Student: `r1.py`, a stdlib logistic
regression on 14 profile + content features. Raw output: [R1-RESULTS.txt](R1-RESULTS.txt).

## Teacher-label quality fix

The first run (`profile_triage.py --score`) returned exactly 0.5 — its "no SCORE line" fallback — for 137 of 316
quals profiles: the reasoning model used up the 1,200-token output budget before answering. `r1_teacher.py` uses the
same prompt and model with a 4,000-token budget (one retry at 8,000) and records no-answers as null: **4 no-answers
in 2,777 calls**. The same fallback affects the season's silver labels (R5 addendum).

## Results

**1. The student only loosely copies the teacher on held-out events** (AUC vs the teacher's call, leave-one-event-
out): quals 0.78, inv2 0.81, inv3 0.82, inv4 0.78, inv5 0.84, inv6 0.67.

**2. At a realistic alarm budget the student loses** (recall on all 1,800 R4 plants, top-N hosts per day, N = the
rules' own alarm count): rules 36 % [32–40], isolation forest (R3, no labels) 45 % [33–56], **student 24 % [19–30]**;
student − rules **−11.9 % [−19.1 to −4.4]** (paired, significant). It catches no fresh brute force and almost no
beacons.

**3. Is it the student or the teacher?** On 299 planted attacks the teacher also judged (stratified, 30 per attack ×
placement; hidden plants shown with their host's real content):

| attack | place | teacher | student | rules |
|---|---|---|---|---|
| portscan | fresh / hidden | 100 % / 87 % | 100 % / 80 % | 77 % / 10 % |
| sweep | fresh / hidden | 87 % / 69 % | 77 % / 48 % | 27 % / 7 % |
| bruteforce | fresh / hidden | 40 % / 70 % | 0 % / 47 % | 40 % / 7 % |
| exfil | hidden | 70 % | 97 % | 27 % |
| flood | fresh / hidden | 100 % / 100 % | 100 % / 100 % | 100 % / 60 % |
| beacon | hidden | 53 % | 60 % | 23 % |
| **all** | | **78 %** [73–82] | **71 %** [66–76] | 38 % [33–43] |
| **ordinary hosts also flagged** | | **37 %** | **23 %** | (rules alarm on 2–6 % of all hosts) |

"Ordinary hosts" = the random, non-alarm part of the teacher sample (1,799 hosts).

## What this says

1. **Distillation works; the teacher is the bottleneck.** The student reaches 71 % of planted attacks against the
   teacher's 78 % (−7 points) while flagging fewer ordinary hosts (23 % vs 37 %). It learned the teacher's main
   cues — failed-connection share up, teams reached down (the scoring engine), established share down.
2. **Judging from a profile summary, the cloud over-alarms**: about a third of ordinary hosts at p ≥ 0.5 — on a
   3,000-host day ~1,100 alarms vs the rules' ~100. High recall, low precision; at a fixed daily budget its ranking
   (and so the student's) is worse than the rules and than R3's label-free isolation forest.
3. **So for profiles, more teacher labels will not help; a better teacher or better inputs will** — richer
   features (S6), JA4 / YARA / unused logs (S3–S5), or combining the teacher with independent signals (R2), whose
   label model can down-weight a noisy labeller.

## Against the R1 criteria

- Student within 0.03 of the teacher's AUC on the held-out event — **not met** (−7 points of recall on planted
  attacks; 0.67–0.84 agreement).
- Beats the untrained 4B on the R4 planted set — **not measured** (the 4B has never scored profiles; needs a Mac run).
- Runs fully offline — **met** (14 weights, stdlib).

## Caveats

- "Ordinary hosts" may include real attackers the rules miss, so 37 % / 23 % overstate false alarms somewhat.
- Same synthetic plants as R4 (its caveats apply); the teacher sample is 5 plants per cell per event, so per-cell
  CIs are wide.
- The rules' 38 % here (vs 36 % on all 1,800) is the same detector on the 299-plant subsample.
