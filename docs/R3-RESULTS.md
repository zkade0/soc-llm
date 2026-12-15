# R3 — unsupervised baseline: learn "normal" with no labels (2026-11-04)

V8-PLAN.md R3. `r3.py` → raw output [R3-RESULTS.txt](R3-RESULTS.txt). No labels anywhere: each scorer learns from one
event's own host profiles and is tested on R4's 1,800 planted attacks (labels known by construction).

## Method (fixed before looking at any plant)

- Unit: one behavioural profile per source host per day (flow_profile.py, same code as R4). 11 features: log of
  flows, destinations, teams, ports, egress, ingress, out/in ratio, median duration; failed and established
  fractions; beacon series.
- **Robust z**: per-feature distance from the median in MAD units, baseline per netmap role (team vs other).
- **Isolation forest**: 200 trees on 256-point subsamples (stdlib implementation).
- **Base-rate honest budget**: each day the analyst reviews N hosts, where N = the hosts the existing behaviour rules
  already alarm on that day (47–186 per event). A plant is caught if it ranks in the top N (a hidden plant replaces
  its host's real profile). So the comparison with the rules is at **equal alarm volume**.

## Results — recall at the rules' own budget, six events (95 % CI, event bootstrap)

| attack | place | rules (R4) | robust z | isolation forest |
|---|---|---|---|---|
| portscan | fresh | 67 % | 73 % | 56 % |
| portscan | hidden | 18 % | 1 % | **45 %** |
| sweep | fresh | 18 % | 11 % | 10 % |
| sweep | hidden | 4 % | 67 % | 11 % |
| bruteforce | fresh | 43 % | 48 % | 66 % |
| bruteforce | hidden | 12 % | 1 % | **32 %** |
| exfil | hidden | 29 % | 1 % | **43 %** |
| flood | fresh | 100 % | 83 % | 100 % |
| flood | hidden | 54 % | 22 % | **81 %** |
| beacon | hidden | 15 % | 1 % | 9 % |
| **all** | | **36 %** [32–40] | 31 % [17–42] | **45 %** [33–56] |

Paired difference on the same plants: isolation forest − rules **+9.2 % [−3.4 to +21.1]**; robust z − rules
−5.3 % [−22.1 to +8.3]. Neither is significant.

## What this says

1. **A label-free anomaly detector matches the hand-set rules at equal alarm volume** (+9 points, CI includes 0).
   That is the honest headline: no rule writing, no labels, same recall.
2. **It may help exactly where the rules fail — attacks hidden inside a real host** (portscan 45 vs 18, brute force
   32 vs 12, exfil 43 vs 29, flood 81 vs 54). The rules use fixed thresholds on whole-day fractions, which a busy
   host dilutes; the forest judges a host against the shape of every other host. This slice was chosen after seeing
   the results, so it is a hypothesis for the next test (fresh seeds), not a finding.
3. **Neither finds beacons** (9–15 %): a few hundred small periodic connections barely move a whole-day profile.
   The dedicated beacon detector does (85 %, R4) — periodicity needs its own test, not anomaly scoring.
4. **Robust z is unstable** (event-to-event spread 17–42 %; 67 % on hidden sweeps but ~1 % on every other hidden
   attack): one feature's MAD collapsing to near zero in some events dominates the score. Not usable as is.

## Caveats

- Same synthetic plants as R4 (its caveats apply). Background hosts include real red-team hosts, which compete for
  the budget — realistic, but it means recall here is measured against a budget partly spent on true positives.
- Budget = the rules' alarm count is a choice; a smaller budget lowers every column.
