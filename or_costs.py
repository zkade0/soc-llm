#!/usr/bin/env python3
"""What the cluster's LLM work would have cost on cloud APIs: the top-50 OpenRouter models by tokens used this week,
priced from OpenRouter's public model list, applied to the token counts measured with count_tokens.py.
Writes COSTS.md. Re-run with updated WORKLOADS after new runs (e.g. the final Invitational 5 numbers).
Data sources: https://openrouter.ai/api/v1/models (prices) and /api/frontend/v1/rankings/models?view=week (usage;
undocumented endpoint behind openrouter.ai/rankings). Stdlib only."""
import collections, datetime, json, re, urllib.request

UA = {"User-Agent": "Mozilla/5.0 (mac-cluster cost estimate)"}
get = lambda u: json.load(urllib.request.urlopen(urllib.request.Request(u, headers=UA), timeout=60))

# ---- measured workloads (tokens), see count_tokens.py ----
PREFIX = 73          # shared system+question prefix: read once locally, re-sent on every cloud API call
PER_EVENT_IN = 108   # avg event text + chat-template tail, measured over the 29,788-event WRCCDC run
WORKLOADS = {
    # everything the cluster's models have read (count_tokens.py): WRCCDC 1 GB run 3,214,285 + Invitational 5
    # 7,648,493 (exact) + ~835k benchmarks/demos/live runs (estimated); ~25k generated
    "All cluster work so far (local, as processed)": (11_698_000, 25_000),
    # 1 GB WRCCDC bulk run: exact 3,214,285 local tokens; on an API every call re-sends the 73-token prefix,
    # and each classification returns 1 token
    "WRCCDC 1 GB run on an API (29,788 calls)": (3_214_285 + PREFIX * 29_788, 29_788),
    # Invitational 5 full day (151.7 GiB, 2.11M events): 69,836 distinct signatures, avg ~99 event tokens each
    "Invitational 5 full day on an API (69,836 calls)": (69_836 * (PREFIX + 99), 69_836),
    "Per 1,000 events on an API": (1000 * (PREFIX + PER_EVENT_IN), 1000),
}

models = {m["id"]: m for m in get("https://openrouter.ai/api/v1/models")["data"]}
by_canon = {m.get("canonical_slug"): m for m in models.values() if m.get("canonical_slug")}
rows = get("https://openrouter.ai/api/frontend/v1/rankings/models?view=week")["data"]
days = sorted({r["date"][:10] for r in rows})
usage = collections.Counter()
for r in rows:  # merge variants (standard/free/...) of the same model
    usage[r["model_permaslug"]] += (r.get("total_prompt_tokens") or 0) + (r.get("total_completion_tokens") or 0)


def resolve(slug):
    """permaslug (e.g. deepseek/deepseek-v4-flash-20260731) -> priced (non-free) model entry"""
    m = by_canon.get(slug) or models.get(slug) or models.get(re.sub(r"-\d{8}$", "", slug))
    if m and ":" in m["id"]:  # ':free' / ':batch' etc. -> the standard listing when there is one
        m = models.get(m["id"].split(":")[0], m)
    return m


out, n_priced = [], 0
for slug, toks in usage.most_common():
    m = resolve(slug)
    if not m or float(m["pricing"].get("prompt", -1)) < 0:
        continue
    pin, pout = float(m["pricing"]["prompt"]), float(m["pricing"]["completion"])
    lp = "logprobs" in (m.get("supported_parameters") or [])
    out.append((slug, m["id"] + (" (free only)" if pin == pout == 0 else ""), toks, pin * 1e6, pout * 1e6, lp,
                [pin * i + pout * o for i, o in WORKLOADS.values()]))
    if len(out) == 50:
        break

now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
L = [f"# What the cluster's work would cost on cloud APIs\n",
     f"Generated {now} by `or_costs.py`. Prices: OpenRouter public model list. Ranking: OpenRouter tokens used "
     f"{days[0]} .. {days[-1]} (top 50 models by prompt+completion tokens, variants merged). Prices are "
     f"OpenRouter list prices per token (no prompt-cache or batch discounts).\n",
     "## Workloads priced\n", "| workload | input tokens | output tokens |", "|---|---:|---:|"]
L += [f"| {k} | {i:,} | {o:,} |" for k, (i, o) in WORKLOADS.items()]
L += ["\nLocal cluster tokens are from `count_tokens.py` (exact for the WRCCDC 1 GB run and the Invitational 5 "
      "full-day run, estimated for benchmarks/demos). On an API every classification re-sends the "
      f"{PREFIX}-token prompt prefix, which the local `qclassd` reads only once.\n",
      "## Top 50 OpenRouter models\n",
      "| # | model | tokens this week | $/M in | $/M out | logprobs | all work so far | WRCCDC 1 GB run | Invitational 5 day | per 1,000 events |",
      "|---:|---|---:|---:|---:|:---:|---:|---:|---:|---:|"]
money = lambda x: f"${x:,.2f}" if x >= 0.01 else (f"${x:.4f}" if x > 0 else "$0")
for n, (slug, mid, toks, pin, pout, lp, costs) in enumerate(out, 1):
    L.append(f"| {n} | `{mid}` | {toks/1e12:.2f}T | {pin:.2f} | {pout:.2f} | {'yes' if lp else 'no'} | "
             + " | ".join(money(c) for c in costs) + " |")
c = [r[6] for r in out if r[3] or r[4]]  # summary over paid models only
srt = lambda i: sorted(x[i] for x in c)
L += ["\n## Summary\n",
      f"Over the {len(c)} paid models (free-only listings excluded):\n",
      "| workload | cheapest | median | most expensive |", "|---|---:|---:|---:|"]
for i, k in enumerate(WORKLOADS):
    s = srt(i)
    L.append(f"| {k} | {money(s[0])} | {money(s[len(s)//2])} | {money(s[-1])} |")
lp_n = sum(r[5] for r in out)
L += [f"\n{lp_n} of these 50 models expose `logprobs` on OpenRouter; the one-token classifier (`classify.py`) "
      "needs them. Without logprobs you'd have to generate the answer (or JSON), losing the probability score.\n",
      "## The local cluster, for comparison\n",
      "- Measured draw under classification load (mactop): ~42 W per Mac (GPU ~23 W), ~6 W idle.\n"
      "- WRCCDC 1 GB run: 3 Macs x 63 min x 42 W = ~0.13 kWh, about **$0.02** at an assumed $0.12/kWh.\n"
      "- Invitational 5 full day: 3 Macs x ~3.4 h at up to 42 W = ~0.4 kWh, about **$0.05**.\n"
      "- Per 1,000 events: 1,000 / ~7.9 events/s = ~127 s on 3 Macs, ~4.4 Wh, about **$0.0005** of electricity.\n"
      "- Not included: the hardware itself (3 x M2 Pro Mac mini, 16 GB), which dominates the local cost. Break-even "
      "vs an API = hardware cost / (API $ per 1,000 events - ~$0.0005) x 1,000 events.\n",
      "## Caveats\n",
      "- Standard list prices. Prompt caching would cut the repeated 73-token prefix, and many models also have a "
      "`:batch` listing at a discount (the offline WRCCDC runs would qualify; real-time streaming would not).\n"
      "- Reasoning models may add hidden reasoning tokens unless reasoning is disabled; not priced here.\n"
      "- Token counts use Qwen3.5-4B's tokenizer; other models tokenize differently (typically within ~10-20%).\n"
      "- Usage merges each model's variants; prices use its standard paid listing. Models with only a `:free` listing "
      "show $0 and are left out of the summary (free tiers are rate-limited and may log prompts).\n"]
open("COSTS.md", "w").write("\n".join(L) + "\n")
print(f"COSTS.md: {len(out)} models, days {days[0]}..{days[-1]}, {lp_n} with logprobs")
for i, k in enumerate(WORKLOADS):
    s = srt(i); print(f"  {k}: {money(s[0])} .. median {money(s[len(s)//2])} .. {money(s[-1])}")
