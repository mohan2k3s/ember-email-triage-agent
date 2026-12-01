# 3-Minute Demo Script — Email Triage Agent (Muse Ember Hackathon)

Corrected Nov 26, 2026 from SUBMISSION-PACK-DRAFT-nov25.md (supersedes the
original outline, which assumed a Nov 28–29 live run and a $4–$6 proof —
the live run already happened Nov 25).

Record Mon Nov 30, 2026. Target runtime: 3:00.

## Verified numbers (from results-live-2026-11-25.json)

- Dataset: 650 messages / 262 senders (bounded slice of the 128,399-message /
  109,628-unread inbox)
- Groups: Bulk-clear 557 · Keep 77 · Action 9 · Urgent 7 · Protect 0
- Spend: $0.102736 total across 172 trace calls — vs the $4–$6 target and
  the $10 hard cap
- Tests: 128/128 passing (re-verified Nov 27, 2026 via unittest discover)
- Protect pre-filter: 22 candidates in the live run, all labeled Safe
  (verified Nov 27, 2026 directly from results-live-2026-11-25.json:
  phishing_labels = 22, all 'Safe'; calls = 172, spend = $0.102736)

Trace note (resolved Nov 27, 2026): the public prompt/token trace is already
built at submission-trace/ (TRACE.md + trace-calls-public.jsonl) from the
172 calls embedded in results-live-2026-11-25.json — the Mac-only
results.trace.jsonl is NOT a blocker for Dec 1 packaging.

| Time | Beat | On screen / say |
|---|---|---|
| 0:00–0:30 | Problem | 128,399 messages / 109,628 unread. $10 Ember-only cap, testing included. A naive per-email pass ≈ $11.50 per 100k — over budget before you start. |
| 0:30–1:20 | Free first, then sender-first | Deterministic rules decided 329/650 for $0. Then 1–3 samples per sender, verdicts propagate. Cost counter visible, ticking in fractions of a cent. |
| 1:20–2:00 | Batched triage + approval groups | Batched pass over the remainder. Show the real groups: Bulk-clear 557 / Keep 77 / Action 9 / Urgent 7. Nothing deletes without human approval. |
| 2:00–2:35 | Protection, honestly | Pre-filter candidates → Ember vetted every one → Protect 0, because all were genuine marketing mail. Then the new layers, capabilities only (no parameters — detection internals are confidential): risk scoring, TTL/intent labels, deadline extraction, Top Offenders, and a self-learning loop that retunes from the human's own decisions — scoring only, never execution. |
| 2:35–3:00 | Proof + permanence | Final spend $0.1027 of $10, 172 calls in the trace. Approved Bulk-clear can become permanent the safe way: Gmail filter created + verified FIRST, then backlog trashed; a failed filter means no delete; Protect senders are vetoed entirely. Note honestly: live filter creation is currently blocked connector-side, so execution stays inert until that lifts and the user approves. |

## Notes

- Keep the cost counter visible in a corner/terminal throughout — the spend
  *is* the story ("Scale the Real World").
- Use the real trace from the Nov 25 live run, not a mock trace.
- No detection internals (weights, thresholds, blocklist) in any public text;
  the public repo ships the SAMPLE rulebook only.
