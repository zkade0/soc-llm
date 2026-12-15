# What the cluster's work would cost on cloud APIs

Generated 2026-09-23 14:09 by `or_costs.py`. Prices: OpenRouter public model list. Ranking: OpenRouter tokens used 2026-09-17 .. 2026-09-22 (top 50 models by prompt+completion tokens, variants merged). Prices are OpenRouter list prices per token (no prompt-cache or batch discounts).

## Workloads priced

| workload | input tokens | output tokens |
|---|---:|---:|
| All cluster work so far (local, as processed) | 11,698,000 | 25,000 |
| WRCCDC 1 GB run on an API (29,788 calls) | 5,388,809 | 29,788 |
| Invitational 5 full day on an API (69,836 calls) | 12,011,792 | 69,836 |
| Per 1,000 events on an API | 181,000 | 1,000 |

Local cluster tokens are from `count_tokens.py` (exact for the WRCCDC 1 GB run and the Invitational 5 full-day run, estimated for benchmarks/demos). On an API every classification re-sends the 73-token prompt prefix, which the local `qclassd` reads only once.

## Top 50 OpenRouter models

| # | model | tokens this week | $/M in | $/M out | logprobs | all work so far | WRCCDC 1 GB run | Invitational 5 day | per 1,000 events |
|---:|---|---:|---:|---:|:---:|---:|---:|---:|---:|
| 1 | `z-ai/glm-5.3-flash` | 18.43T | 0.15 | 0.50 | yes | $1.77 | $0.82 | $1.84 | $0.03 |
| 2 | `deepseek/deepseek-v4.1-flash` | 17.83T | 0.10 | 0.50 | yes | $1.18 | $0.55 | $1.24 | $0.02 |
| 3 | `tencent/hy4-preview` | 12.94T | 0.83 | 2.50 | no | $9.82 | $4.57 | $10.19 | $0.15 |
| 4 | `deepseek/deepseek-v4-flash-0731` | 9.73T | 0.04 | 0.64 | yes | $0.48 | $0.23 | $0.53 | $0.0079 |
| 5 | `openai/gpt-5.6-luna` | 8.71T | 0.20 | 1.20 | no | $2.37 | $1.11 | $2.49 | $0.04 |
| 6 | `xiaomi/mimo-v2.5` | 6.43T | 0.14 | 0.28 | no | $1.64 | $0.76 | $1.70 | $0.03 |
| 7 | `nvidia/nemotron-3-ultra-550b-a55b` | 5.12T | 0.60 | 2.40 | no | $7.08 | $3.30 | $7.37 | $0.11 |
| 8 | `tencent/hy3` | 4.21T | 0.08 | 0.33 | no | $0.97 | $0.45 | $1.01 | $0.02 |
| 9 | `deepseek/deepseek-v4-flash` | 3.51T | 0.08 | 0.16 | yes | $0.93 | $0.43 | $0.96 | $0.01 |
| 10 | `z-ai/glm-5.3` | 3.14T | 0.84 | 2.64 | yes | $9.89 | $4.61 | $10.27 | $0.15 |
| 11 | `google/gemini-3.8-flash` | 2.22T | 0.75 | 3.75 | no | $8.87 | $4.15 | $9.27 | $0.14 |
| 12 | `meta/muse-spark-1.3-contributor` | 2.18T | 0.10 | 0.20 | no | $1.17 | $0.54 | $1.22 | $0.02 |
| 13 | `openai/gpt-5.6-sol` | 1.90T | 2.00 | 10.00 | no | $23.65 | $11.08 | $24.72 | $0.37 |
| 14 | `openai/gpt-6-astra` | 1.85T | 10.00 | 50.00 | no | $118.23 | $55.38 | $123.61 | $1.86 |
| 15 | `upstage/solar-pro4` | 1.73T | 0.09 | 0.36 | no | $1.06 | $0.50 | $1.11 | $0.02 |
| 16 | `z-ai/glm-5.2` | 1.71T | 0.65 | 2.04 | yes | $7.65 | $3.56 | $7.95 | $0.12 |
| 17 | `anthropic/claude-sonnet-5` | 1.49T | 2.00 | 10.00 | no | $23.65 | $11.08 | $24.72 | $0.37 |
| 18 | `minimax/minimax-m3` | 1.48T | 0.30 | 1.20 | yes | $3.54 | $1.65 | $3.69 | $0.06 |
| 19 | `moonshotai/kimi-k3` | 1.45T | 3.00 | 15.00 | yes | $35.47 | $16.61 | $37.08 | $0.56 |
| 20 | `poolside/laguna-s-2.1` | 1.25T | 0.09 | 0.18 | no | $1.06 | $0.49 | $1.09 | $0.02 |
| 21 | `deepseek/deepseek-v4-pro-0813` | 1.19T | 0.46 | 1.39 | yes | $5.44 | $2.53 | $5.65 | $0.09 |
| 22 | `anthropic/claude-opus-5` | 1.19T | 5.00 | 25.00 | no | $59.12 | $27.69 | $61.80 | $0.93 |
| 23 | `inclusionai/ling-3.0-flash-fin` | 1.16T | 0.06 | 0.18 | no | $0.71 | $0.33 | $0.73 | $0.01 |
| 24 | `deepseek/deepseek-v4-pro` | 0.87T | 0.95 | 1.89 | yes | $11.12 | $5.16 | $11.50 | $0.17 |
| 25 | `google/gemini-3-flash-preview` | 0.80T | 0.50 | 3.00 | no | $5.92 | $2.78 | $6.22 | $0.09 |
| 26 | `dots-studio/dots-3-note-preview:free (free only)` | 0.69T | 0.00 | 0.00 | no | $0 | $0 | $0 | $0 |
| 27 | `google/gemini-2.5-flash-lite` | 0.67T | 0.10 | 0.40 | no | $1.18 | $0.55 | $1.23 | $0.02 |
| 28 | `nvidia/nemotron-3.5-lightning` | 0.64T | 0.08 | 0.20 | yes | $0.94 | $0.44 | $0.97 | $0.01 |
| 29 | `inclusionai/ling-3.0-flash-vl` | 0.63T | 0.06 | 0.18 | yes | $0.71 | $0.33 | $0.73 | $0.01 |
| 30 | `openai/gpt-oss-120b` | 0.60T | 0.15 | 0.60 | yes | $1.77 | $0.83 | $1.84 | $0.03 |
| 31 | `openai/gpt-5.6-terra` | 0.60T | 2.00 | 12.00 | no | $23.70 | $11.14 | $24.86 | $0.37 |
| 32 | `nex-agi/nex-n2.5-pro` | 0.59T | 0.07 | 0.25 | yes | $0.88 | $0.41 | $0.92 | $0.01 |
| 33 | `google/gemini-3.7-flash` | 0.55T | 0.75 | 3.75 | no | $8.87 | $4.15 | $9.27 | $0.14 |
| 34 | `google/gemini-3.1-flash-lite` | 0.51T | 0.25 | 1.50 | no | $2.96 | $1.39 | $3.11 | $0.05 |
| 35 | `anthropic/claude-fable-5.1` | 0.50T | 10.00 | 50.00 | no | $118.23 | $55.38 | $123.61 | $1.86 |
| 36 | `google/gemini-2.5-flash` | 0.50T | 0.30 | 2.50 | no | $3.57 | $1.69 | $3.78 | $0.06 |
| 37 | `qwen/qwen3.8-flash` | 0.47T | 0.15 | 0.47 | yes | $1.77 | $0.82 | $1.83 | $0.03 |
| 38 | `anthropic/claude-opus-4.8` | 0.44T | 5.00 | 25.00 | no | $59.12 | $27.69 | $61.80 | $0.93 |
| 39 | `qwen/qwen3.7-flash` | 0.41T | 0.03 | 0.13 | yes | $0.35 | $0.17 | $0.37 | $0.0056 |
| 40 | `thinkingmachines/inkling` | 0.40T | 1.00 | 4.05 | no | $11.80 | $5.51 | $12.29 | $0.19 |
| 41 | `qwen/qwen3.8-max-0902` | 0.40T | 2.00 | 6.00 | yes | $23.55 | $10.96 | $24.44 | $0.37 |
| 42 | `deepseek/deepseek-v3.2` | 0.39T | 0.27 | 0.40 | yes | $3.16 | $1.46 | $3.26 | $0.05 |
| 43 | `google/gemma-4-31b-it` | 0.39T | 0.09 | 0.34 | yes | $1.06 | $0.50 | $1.10 | $0.02 |
| 44 | `anthropic/claude-sonnet-4.6` | 0.35T | 3.00 | 15.00 | no | $35.47 | $16.61 | $37.08 | $0.56 |
| 45 | `qwen/qwen3.8-27b` | 0.35T | 0.42 | 3.00 | yes | $4.99 | $2.35 | $5.25 | $0.08 |
| 46 | `nvidia/nemotron-3-super-120b-a12b` | 0.34T | 0.08 | 0.45 | yes | $0.95 | $0.44 | $0.99 | $0.01 |
| 47 | `google/gemma-4-26b-a4b-it` | 0.32T | 0.09 | 0.30 | yes | $1.06 | $0.49 | $1.10 | $0.02 |
| 48 | `x-ai/grok-4.6` | 0.31T | 2.00 | 6.00 | yes | $23.55 | $10.96 | $24.44 | $0.37 |
| 49 | `openai/gpt-5.6-luna-pro` | 0.30T | 0.20 | 1.20 | no | $2.37 | $1.11 | $2.49 | $0.04 |
| 50 | `inclusionai/ling-3.0-flash-sante:free (free only)` | 0.29T | 0.00 | 0.00 | yes | $0 | $0 | $0 | $0 |

## Summary

Over the 48 paid models (free-only listings excluded):

| workload | cheapest | median | most expensive |
|---|---:|---:|---:|
| All cluster work so far (local, as processed) | $0.35 | $3.54 | $118.23 |
| WRCCDC 1 GB run on an API (29,788 calls) | $0.17 | $1.65 | $55.38 |
| Invitational 5 full day on an API (69,836 calls) | $0.37 | $3.69 | $123.61 |
| Per 1,000 events on an API | $0.0056 | $0.06 | $1.86 |

24 of these 50 models expose `logprobs` on OpenRouter; the one-token classifier (`classify.py`) needs them. Without logprobs you'd have to generate the answer (or JSON), losing the probability score.

## The local cluster, for comparison

- Measured draw under classification load (mactop): ~42 W per Mac (GPU ~23 W), ~6 W idle.
- WRCCDC 1 GB run: 3 Macs x 63 min x 42 W = ~0.13 kWh, about **$0.02** at an assumed $0.12/kWh.
- Invitational 5 full day: 3 Macs x ~3.4 h at up to 42 W = ~0.4 kWh, about **$0.05**.
- Per 1,000 events: 1,000 / ~7.9 events/s = ~127 s on 3 Macs, ~4.4 Wh, about **$0.0005** of electricity.
- Not included: the hardware itself (3 x M2 Pro Mac mini, 16 GB), which dominates the local cost. Break-even vs an API = hardware cost / (API $ per 1,000 events - ~$0.0005) x 1,000 events.

## Caveats

- Standard list prices. Prompt caching would cut the repeated 73-token prefix, and many models also have a `:batch` listing at a discount (the offline WRCCDC runs would qualify; real-time streaming would not).
- Reasoning models may add hidden reasoning tokens unless reasoning is disabled; not priced here.
- Token counts use Qwen3.5-4B's tokenizer; other models tokenize differently (typically within ~10-20%).
- Usage merges each model's variants; prices use its standard paid listing. Models with only a `:free` listing show $0 and are left out of the summary (free tiers are rate-limited and may log prompts).

