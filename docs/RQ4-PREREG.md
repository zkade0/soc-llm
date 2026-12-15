# RQ4 — pre-registration: the ingestion rate at which real-time triage stops keeping up (2026-11-30)

Written and committed **before any real RQ4 run**. Code: `rq4.py`. It was mock-tested only, against fake servers
with fixed delays.

Proposal RQ4: *under which operating mode — real-time streaming or retrospective batch — is each deployment paradigm
best suited, and at what log ingestion rate (events/second) does each model become non-viable for real-time use?*

## Design

- **Stream:** inv5's real event stream (`datasets/invitationals5/events.jsonl.gz`, 2.26 M events).
  - Replayed from a busy slice that starts halfway through the day's events, by time. Every rate uses the same slice.
  - Time is compressed: events arrive at exactly `rate` per second.
- **Pipeline model (as `stream.py`):**
  - A signature seen before reuses its cached verdict at once.
  - A new signature is queued for the model, and every event carrying it waits for that verdict.
  - The cache starts warm with every signature seen before the slice (58,427 in the dry run), as a live system would
    already hold them.
- **Late event:** its verdict arrives more than **5 s** after it (the proposal's streaming budget). Events still
  waiting after a 30 s grace period count as late.
- **Local arm:**
  - One Mac mini running `qclassd.py` with the production 4-bit model and full-precision KV.
  - One worker, up to 8 queued signatures per request. qclassd runs one forward pass at a time, so this is
    single-node capacity.
  - Rates: 25, 50, 100, 200, 400, 800 and 1,600 events/s, 90 s each.
- **Cloud arm:**
  - The cloud reasoning model (DeepSeek-Flash via opencode-go, `cloud_adjudicate.ask`), 8 concurrent calls, one
    signature per call.
  - Rates: 10, 25, 50 and 100 events/s, 60 s each.
  - At most 150 calls per rate, about 600 in total (~$0.13 metered, $0 on the subscription). Signatures beyond the
    cap count as late and are reported as "capped".

## Primary (per arm)

**The highest tested rate at which ≤ 1 % of all events are late.** The non-viable rate is the next tested rate above
it.

## Secondary

- Lateness among only the events that had to wait for the model (cache misses).
- Median and 95th-percentile wait.
- Backlog at the end of the run.
- New-signature rate per second at each replay rate. This links the result to the earlier estimate: one Mac ≈ 2.5
  verdicts/s → about 150 events/s per Mac at a 1.7 % cache-miss rate. The estimate is reported as confirmed or not.

## Known limits, stated now

- **Time compression changes the mix.** At high rates, signatures that would arrive minutes apart arrive seconds
  apart. That stresses the model harder than a real network at the same average rate would.
- **The test measures the model tier only.** Zeek's own delay (it reports a connection only when it closes; p50 13 s
  end to end in the September replay) is outside it.
- **The laptop drives the test over Wi-Fi,** which adds a few milliseconds per request.
- **Cloud results depend on the provider's load and rate limits on the day.** They are one sample, not a constant.

## Deviations (appended after the pre-registration)

- **2026-11-30, cloud arm, first attempt: invalid.** All 292 calls failed instantly with HTTP 403 ("An active OpenCode
  Go subscription is required"). The subscription had lapsed, so no cloud verdict was returned and the run measured
  nothing. Outputs are quarantined in `datasets/v8/rq4/invalid-403-2026-11-30/` (gitignored) and not reported. To
  rerun: renew the subscription, or switch the arm to OpenRouter (per-token billing, ~$0.13 for the capped run).
  Lesson, now a gotcha: check the cloud with one call before a timed run, and treat `errors` > 0 as a failed run.
- **2026-12-06, local arm on mac2, harness on the Mac.** The laptop could not stay on, so `rq4.py --local` runs on
  mac2 itself against `http://127.0.0.1:8097` (before RQ2, with nothing else on the GPU). This removes the LAN
  round trip (a few ms per batch) from every verdict, so the measured capacity is slightly optimistic compared with
  a SOC sensor sending events to a separate Mac. The driver's 5 ms event-release loop shares the CPU but not the
  GPU. Logged before the run.
- **2026-12-06, cloud arm via OpenRouter.** The opencode-go subscription has lapsed, so the cloud arm runs on the same
  model (DeepSeek V4.1 Flash, `deepseek/deepseek-v4.1-flash-1017`) through OpenRouter (`rq4.py --cloud --provider
  openrouter`; key `OPENROUTER_API_KEY` in `.env`). Same prompt, rates, concurrency (8) and call cap (150 per rate).
  OpenRouter adds its own routing hop and may serve the model from a different backend than opencode-go did, so
  the cloud latencies describe OpenRouter's service on the day, not the original provider's. Estimated cost about
  $0.11 (600 calls at $0.02 / $0.20 per million tokens). Logged before the run.
- **2026-12-15, cloud arm run (result).** Run from the laptop (`python3 rq4.py --cloud --provider openrouter`) over
  Wi-Fi, so cloud waits include the LAN/Internet round trip that the local arm's (harness on the Mac) exclude. 292
  calls, 0 errors, $0.044. Primary: 50 events/s (0.9 % late), non-viable at 100 (3.6 % late; 25 signatures capped).
  The preflight call passed first. Raw results in `datasets/v8/rq4/cloud_*.json`, table in `docs/RQ4-RESULTS.txt`.
