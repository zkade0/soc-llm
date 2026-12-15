# Cost model: local cluster vs cloud API (2026-11-03)

Reproducible via `cost_report.py` (live OpenRouter prices). The research question is whether local
LLM triage earns its keep against a cloud API. Prices per 1M tokens, fetched today; the Flash output
token count (~400 reasoning tokens) is the key estimate and the dominant cost driver.

Workload: an Invitational-5-scale day = **69,836 distinct signatures** (one model call each); a
competition ≈ **4 events**. The local 4B is a one-token classifier; Flash is a reasoning model.

| tier | $/call | calls/event | **$/event** | **$/competition** | notes |
|---|--:|--:|--:|--:|---|
| Local cluster (electricity only) | $0.00000 | 69,836 | **$0.12** | **$0.46** | ~$0.12/event-day of power + ~$3,897 one-time hardware; offline, no recurring bill, real-time |
| 4B-equivalent on a cheap API (openai/gpt-oss-20b) | $0.00001 | 69,836 | **$0.37** | **$1.48** | 1-token output keeps it cheap, but re-sends the prefix every call |
| Full-Flash, every signature (deepseek/deepseek-v4.1-flash) | $0.00021 | 69,836 | **$14.84** | **$59.35** | reasoning output dominates; best accuracy (AUC 0.872) |
| Full-Flash, the snapshot we ran (deepseek/deepseek-v4.1-flash-1017) | $0.00056 | 69,836 | **$39.32** | **$157.30** | same quality, pricier dated snapshot |
| Reviewer, top-500 only (deepseek/deepseek-v4.1-flash) | $0.00021 | 500 | **$0.11** | **$0.42** | 4B triages all (free); Flash reviews its highest-score sigs -- the CHEAP lever |
| Reviewer, top-N + uncertain band (deepseek/deepseek-v4.1-flash) | $0.00021 | 10,894 | **$2.31** | **$9.26** | the 0.3-0.7 band is 15.6% on the hedging 4B (measured) -- the EXPENSIVE lever; calibrate the 4B or skip it |
| Behavioural triage, entity profiles (deepseek/deepseek-v4.1-flash) | $0.00021 | 209 | **$0.04** | **$0.18** | flow_profile -> ~200 rich per-entity units; cheapest meaningful tier, caught every known actor |

### Prices used (OpenRouter, per 1M tokens, as of 2026-11-03)

- `deepseek/deepseek-v4.1-flash`: in $0.045 / out $0.500
- `deepseek/deepseek-v4.1-flash-1017`: in $0.300 / out $1.200
- `deepseek/deepseek-v4-pro`: in $1.600 / out $3.200
- `z-ai/glm-5.2`: in $0.006 / out $6.800
- `openai/gpt-oss-20b`: in $0.030 / out $0.130

### Takeaways

- **Local is not free, but it has no recurring bill.** Full-cloud-on-everything is $59-157 *every*
  competition; the Mac cluster is ~$3,897 one-time plus ~$0.46 of electricity per competition,
  runs offline/air-gapped, and nothing leaves the network. It beats full-cloud on cost after
  ~25-66 competitions; but the cloud *reviewer* tier (~$0.18) is already competitive with the
  power bill, so the local cluster’s real win is ownership + offline + real-time, not pennies.
- **Pick the lever carefully.** `top-N only` is cheap (hundreds of calls); the `0.3-0.7 uncertain band`
  is **15.6%** of signatures on the deployed 4B (measured on inv5, not the ~2% first assumed) because the
  4B hedges (only 22% of its scores are decisive) — so the band is the EXPENSIVE lever. Either calibrate
  the 4B so the band shrinks, or review top-N only.
- **Behavioural triage is the cheapest meaningful tier.** flow_profile.py collapses ~70k signatures to a
  few hundred per-entity profiles; triaging the ~200 interesting ones caught every known actor (scanners,
  C2, flood) for ~$0.04/event. Fewer, richer units beat more calls.
- **opencode-go is a flat subscription** (marginal ~$0 within quota, but real rate limits: a rolling
  window throttles bursts) — these per-call $ are the true economic cost / what a metered API would bill,
  i.e. the number that justifies the local cluster. Full-Flash-on-everything (280k calls/competition)
  would blow the subscription many times over; the reviewer/behavioural tiers fit comfortably.
- **This project's cloud reference was subscription-free, but not actually free.** The 2,695 stratified
  silver-label sample calls we ran across the six events (deepseek-v4.1-flash) cost $0 on the opencode-go
  subscription; at the live per-token rate above they would bill **~$0.57** metered.
  The cloud was used here for label *quality* (a silver standard to score the local 4B against), not because it is free.
- **Reasoning output is the cost driver**, not input: Flash's ~400 output tokens at the output price dwarf
  the ~277 input tokens. GLM-5.2's $6.80/1M output (and worse accuracy) makes it a non-starter here.

