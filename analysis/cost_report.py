#!/usr/bin/env python3
"""Cost model for the SOC-LLM triage pipeline: local Mac cluster (~free) vs cloud APIs, at CURRENT prices.

This is the core research question -- is local LLM triage worth it vs just paying a cloud API? Pulls live
per-token prices from OpenRouter and applies them to the measured token profile of each tier. Re-run any time;
prices are fetched fresh and the as-of date is stamped into docs/COST.md. Stdlib only.

Token profile (measured): the local 4B is a ONE-TOKEN classifier -- prefix 73 tok read once + ~99 tok/event in,
1 tok out (count_tokens.py / or_costs.py). The cloud adjudicator (deepseek-v4.1-flash) is a REASONING model:
~229-tok system + ~33-tok event in, and HUNDREDS of reasoning tokens out -- that output is the dominant cost.
"""
import json, urllib.request, datetime, os, sys

UA = {"User-Agent": "Mozilla/5.0 (mac-cluster cost estimate)"}
PRICES = {m["id"]: m.get("pricing", {}) for m in
          json.load(urllib.request.urlopen(urllib.request.Request("https://openrouter.ai/api/v1/models", headers=UA), timeout=60))["data"]}


def px(mid):
    p = PRICES.get(mid, {})
    return float(p.get("prompt", 0)) * 1e6, float(p.get("completion", 0)) * 1e6  # $ per 1M in, out


# ---- measured token profile ----
FB_PREFIX, FB_IN, FB_OUT = 73, 99, 1          # local 4B one-token classifier (count_tokens.py)
FL_IN, FL_OUT = 229 + 33 + 15, 400            # Flash adjudicator: system+event in; ~400 reasoning tok out (est.)
SIGS = 69_836                                  # distinct signatures in an Invitational-5-scale day (one API call each)
EVENTS = 4                                     # a competition = ~4 events (quals + inv2/3/4)
TOPN = 500                                     # reviewer, top-N by 4B score only -- the cheap lever
BAND = int(SIGS * 0.156)                       # reviewer, top-N + the 4B's 0.3-0.7 uncertain band = 15.6% MEASURED on inv5
ENTITIES = 209                                 # behavioural triage: ~interesting entity profiles/event (flow_profile -> profile_triage)
HW_ONETIME = 3*1299                            # three M2 Pro Mac minis (16GB), one-time capital cost
ELEC_EVENT = round(3*30*8/1000*0.16, 3)        # 3 Macs ~30W, 8h, $0.16/kWh ~= $0.12 of power per event-day
REF_CALLS = 498 + 499 + 500 + 500 + 199 + 499  # stratified silver-label sample calls actually run this project (6 events)


def call_cost(mid, tin, tout):
    pin, pout = px(mid)
    return (tin * pin + tout * pout) / 1e6


def main():
    flash = "deepseek/deepseek-v4.1-flash"        # what opencode-go / OpenRouter serve (cheap flash)
    flash_dated = "deepseek/deepseek-v4.1-flash-1017"  # the dated snapshot we actually ran on OpenRouter
    # a cheap 1-token-output model to price the *local 4B's* work if it were on an API:
    cheap = "openai/gpt-oss-20b"
    rows = []
    # (label, per-call $, calls/event)
    rows.append(("Local cluster (electricity only)", ELEC_EVENT/SIGS, SIGS, f"~${ELEC_EVENT:.2f}/event-day of power + ~${HW_ONETIME:,} one-time hardware; offline, no recurring bill, real-time"))
    rows.append((f"4B-equivalent on a cheap API ({cheap})", call_cost(cheap, FB_PREFIX + FB_IN, FB_OUT), SIGS, "1-token output keeps it cheap, but re-sends the prefix every call"))
    rows.append((f"Full-Flash, every signature ({flash})", call_cost(flash, FL_IN, FL_OUT), SIGS, "reasoning output dominates; best accuracy (AUC 0.872)"))
    rows.append((f"Full-Flash, the snapshot we ran ({flash_dated})", call_cost(flash_dated, FL_IN, FL_OUT), SIGS, "same quality, pricier dated snapshot"))
    rows.append((f"Reviewer, top-{TOPN} only ({flash})", call_cost(flash, FL_IN, FL_OUT), TOPN, "4B triages all (free); Flash reviews its highest-score sigs -- the CHEAP lever"))
    rows.append((f"Reviewer, top-N + uncertain band ({flash})", call_cost(flash, FL_IN, FL_OUT), BAND, "the 0.3-0.7 band is 15.6% on the hedging 4B (measured) -- the EXPENSIVE lever; calibrate the 4B or skip it"))
    rows.append((f"Behavioural triage, entity profiles ({flash})", call_cost(flash, FL_IN, FL_OUT), ENTITIES, "flow_profile -> ~200 rich per-entity units; cheapest meaningful tier, caught every known actor"))

    asof = datetime.date.today().isoformat()
    lines = [f"# Cost model: local cluster vs cloud API ({asof})", "",
             "Reproducible via `cost_report.py` (live OpenRouter prices). The research question is whether local",
             "LLM triage earns its keep against a cloud API. Prices per 1M tokens, fetched today; the Flash output",
             "token count (~400 reasoning tokens) is the key estimate and the dominant cost driver.", "",
             f"Workload: an Invitational-5-scale day = **{SIGS:,} distinct signatures** (one model call each); a",
             f"competition ≈ **{EVENTS} events**. The local 4B is a one-token classifier; Flash is a reasoning model.", "",
             "| tier | $/call | calls/event | **$/event** | **$/competition** | notes |",
             "|---|--:|--:|--:|--:|---|"]
    for label, pc, calls, note in rows:
        lines.append(f"| {label} | ${pc:.5f} | {calls:,} | **${pc*calls:,.2f}** | **${pc*calls*EVENTS:,.2f}** | {note} |")
    # prices used
    lines += ["", "### Prices used (OpenRouter, per 1M tokens, as of " + asof + ")", ""]
    for mid in ("deepseek/deepseek-v4.1-flash", "deepseek/deepseek-v4.1-flash-1017", "deepseek/deepseek-v4-pro",
                "z-ai/glm-5.2", "openai/gpt-oss-20b"):
        pin, pout = px(mid)
        lines.append(f"- `{mid}`: in ${pin:.3f} / out ${pout:.3f}")
    lines += ["", "### Takeaways", "",
              f"- **Local is not free, but it has no recurring bill.** Full-cloud-on-everything is $59-157 *every*",
              f"  competition; the Mac cluster is ~${HW_ONETIME:,} one-time plus ~${ELEC_EVENT*EVENTS:.2f} of electricity per competition,",
              "  runs offline/air-gapped, and nothing leaves the network. It beats full-cloud on cost after",
              "  ~25-66 competitions; but the cloud *reviewer* tier (~$0.18) is already competitive with the",
              "  power bill, so the local cluster’s real win is ownership + offline + real-time, not pennies.",
              "- **Pick the lever carefully.** `top-N only` is cheap (hundreds of calls); the `0.3-0.7 uncertain band`",
              "  is **15.6%** of signatures on the deployed 4B (measured on inv5, not the ~2% first assumed) because the",
              "  4B hedges (only 22% of its scores are decisive) — so the band is the EXPENSIVE lever. Either calibrate",
              "  the 4B so the band shrinks, or review top-N only.",
              "- **Behavioural triage is the cheapest meaningful tier.** flow_profile.py collapses ~70k signatures to a",
              "  few hundred per-entity profiles; triaging the ~200 interesting ones caught every known actor (scanners,",
              "  C2, flood) for ~$0.04/event. Fewer, richer units beat more calls.",
              "- **opencode-go is a flat subscription** (marginal ~$0 within quota, but real rate limits: a rolling",
              "  window throttles bursts) — these per-call $ are the true economic cost / what a metered API would bill,",
              "  i.e. the number that justifies the local cluster. Full-Flash-on-everything (280k calls/competition)",
              "  would blow the subscription many times over; the reviewer/behavioural tiers fit comfortably.",
              f"- **This project's cloud reference was subscription-free, but not actually free.** The {REF_CALLS:,} stratified",
              f"  silver-label sample calls we ran across the six events (deepseek-v4.1-flash) cost $0 on the opencode-go",
              f"  subscription; at the live per-token rate above they would bill **~${call_cost(flash, FL_IN, FL_OUT)*REF_CALLS:.2f}** metered.",
              "  The cloud was used here for label *quality* (a silver standard to score the local 4B against), not because it is free.",
              "- **Reasoning output is the cost driver**, not input: Flash's ~400 output tokens at the output price dwarf",
              "  the ~277 input tokens. GLM-5.2's $6.80/1M output (and worse accuracy) makes it a non-starter here.", ""]
    out = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "docs", "COST.md")
    open(out, "w").write("\n".join(lines) + "\n")
    print("\n".join(lines))
    print(f"\nwrote {out}")


if __name__ == "__main__":
    sys.exit(main())
