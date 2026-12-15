# S2 — signature coarsening for HTTP content discovery (2026-11-04)

V8-PLAN.md S2. Code: `events_lib.enum_groups` / `events_lib.coarsen`; measured with `./s2.py` → raw output
[S2-RESULTS.txt](S2-RESULTS.txt); used by `day_classify.py --coarsen` (opt-in).

## Problem

The HTTP signature `["HTTP", method, path, UA, (body shape)]` mints one unit per URL. One feroxbuster run produced
1.45M signatures in quals; in inv3 a single source with a **spoofed Chrome user agent** requested 4.42M distinct
paths. Classification then keeps only signatures seen ≥ 10 times, so most of the day goes unscored (quals 39.9 % of
events covered, inv3 16.4 %).

## Rule

Day-wide, per **(source, method, UA)** group: if the UA is a known scan tool (gobuster, feroxbuster, ffuf, DirBuster,
nmap's NSE agent, sqlmap, nikto, …) **or** the group requests **> 500 distinct paths**, its path becomes
`<enum>` + extension class (`.php`, `.bak`, … or `.other`). The body shape stays in the signature, so SQLi or command
payloads keep their own verdicts; for non-tool UAs the source is added, so one enumerator's verdict is not shared.
The 500 threshold sits above the busiest legitimate hosts seen (Windows Update ~350, apt ~290 paths/day) — a
tool-UA list alone would have missed inv3's 4.4M-path enumerator, which used a browser UA.

## Results (all six events; `--min-events 10` as deployed)

| event | signatures before → after | classified before → after | events covered before → after | known actors still covered |
|---|---|---|---|---|
| quals | 1,802,318 → **13,757** | 34,587 → 1,551 | 39.9 % → **99.4 %** | 29 / 29 |
| inv2 | 57,716 → 19,866 | 5,522 → 3,554 | 93.7 % → 97.1 % | 23 / 23 |
| inv3 | 4,485,067 → **14,003** | 6,044 → 3,641 | 16.4 % → **99.8 %** | 13 / 13 |
| inv4 | 87,869 → 39,802 | 13,001 → 7,321 | 95.9 % → 98.4 % | 110 / 110 |
| inv5 | 70,691 → 17,208 | 2,262 → 2,172 | 96.4 % → 98.9 % | 22 / 22 |
| inv6 | 183,070 → 17,536 | 35,462 → 5,182 | 94.9 % → 99.4 % | 7 / 7 |

"Known actors" = netmap red / C2 hosts plus every coarsened enumerator; "still covered" = some of their events are
covered by a classified signature after coarsening if they were before.

## Against the S2 criteria

- **Distinct signatures to tens of thousands — met** (quals 13.8k, inv3 14.0k; all six events 13.8k–39.8k).
- **Coverage toward > 90 % — met everywhere** (97.1–99.8 %).
- **No known actor lost — met** (204 / 204 across events).
- Bonus: far fewer signatures to classify for more coverage (quals 34,587 → 1,551). Only 35–111 new coarse
  signatures per event need a 4B verdict.

## Caveats

- The threshold also catches busy benign clients: inv2's Fedora updater (`libdnf`, > 500 paths) is coarsened. That
  is harmless (one verdict for its paths) but shows the rule is "high-cardinality client", not "attacker".
- The 4B verdict for a coarse signature is scored on one example (the longest), as for every signature; one
  enumerator's 1.4M requests now get one verdict. That is the intent (one finding), but a single unusual request
  inside an enumeration (a hit on a real admin page with a 200) no longer gets its own score unless its body shape
  differs. Status codes are not in the HTTP signature, before or after.
- Coarse-signature verdicts have not been scored yet, so the effect on the 4B's AUC is unmeasured; the labelled sets
  (R5) contain few enumeration signatures, so AUC should barely move.

## Wiring and test

`day_classify.py --coarsen` (opt-in) computes the groups in one extra pass over the events, then rewrites HTTP
signatures before day context is applied. Tested on a copy of inv6 against a stub classifier: without the flag every
output is byte-identical to before; with it, 17,536 signatures, 35 to classify and 99.4 % coverage — exactly what
`s2.py` predicted. Next: score the coarse signatures with the real 4B (35–111 per event, minutes on one Mac).

