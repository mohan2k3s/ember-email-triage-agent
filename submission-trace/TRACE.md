# Prompt / Token Trace — Live Run, Nov 25, 2026

Built Nov 26, 2026 from `results-live-2026-11-25.json`, which was copied back from the Mac run and contains the complete per-call trace (172 calls: timestamp, purpose, input / cached / output tokens, tier, cost, running total). The Mac-only `results.trace.jsonl` is therefore NOT a blocker for the Dec 1 packaging — this trace covers the token/cost half; the three prompt templates ship in `prompts/` (sender_classify.txt, batch_triage.txt, phishing_check.txt).

- Total calls: 172
- Total input tokens: 102,766 (cached: 22,112)
- Total output tokens: 189,157
- Total spend: $0.102736 (file total_spend_usd: $0.102736) — matches exactly
- Messages classified: 650; groups: Urgent 7, Action 9, Keep 77, Bulk-clear 557, Protect 0

## By purpose type

| Purpose | Calls | Input | Cached | Output | Cost |
|---|---:|---:|---:|---:|---:|
| batch_triage | 11 | 20,977 | 2,124 | 43,298 | $0.023545 |
| phishing_check | 3 | 5,132 | 2,482 | 13,559 | $0.007054 |
| sender_classify | 158 | 76,657 | 17,506 | 132,300 | $0.072137 |

## Public-repo safety

- `trace-calls-public.jsonl` in this folder is the public-safe per-call trace: sender addresses stripped from purpose strings, only the purpose type kept.
- Do NOT publish the raw results file publicly — its purpose strings and reasons contain real sender addresses / inbox content.
- If judges require verbatim prompt+response text per call, that lives only in the Mac `results.trace.jsonl`; the token/cost trace above stands on its own otherwise.
