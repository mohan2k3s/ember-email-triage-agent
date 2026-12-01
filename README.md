# Email Triage Agent — Muse Ember Hackathon

A solo, human-in-the-loop email triage agent powered entirely by **Muse Ember**
(Meta Model API) that can clear a real, years-deep inbox — Mohan's:
**128,399 messages / 109,628 unread** at application time — for a few dollars
of the **$10 hard cap** (the cap includes *all* testing; no top-up allowed).

Prize target: **"Scale the Real World"** — a real, messy problem at a scale and
unit cost that only works because Ember is this cheap.

## Why not just classify every email?

A naive per-email pass (~700 tokens in / ~90 out each) costs ≈ **$11.50 per
100k emails** — over budget before you start. This agent never does that:

1. **Sender-first classification** — classify 1–3 sample emails per sender
   (~2,000 senders ≈ **$0.25** estimated). The verdict propagates to *all* mail
   from that sender, so most of the inbox is decided by ~2,000 tiny calls'
   worth of tokens, not 100,000.
2. **Batched triage** — only the unknown / potentially important remainder is
   classified, **20 emails per call**, with the shared instructions sent as a
   **prompt-cached** prefix. Every request stays under the 200K-token tier
   jump. Target ≈ **$0.00010 per email**.
3. **Human approves always** — output is five approval groups —
   **Urgent / Action / Keep / Bulk-clear / Protect** — each with a one-line
   reason. Nothing is deleted, archived, or moved without explicit human
   approval. Approved actions execute through the already-proven Gmail layer
   (see `src/gmail_layer.py`).

## The smart layer — a protection agent, not a cleanup tool

Cleanup is just the visible result. The product protects non-technical
users from the mail that can actually hurt them, using one shared
**rulebook** (`config/rulebook.json`) applied in this order:

0. **Deterministic rules first — $0, no Ember** (`src/rules.py`):
   - **Never-opened rule** — a sender who sent ≥ 5 emails in the last 180
     days and whose mail the user has *never opened* goes to Bulk-clear.
     Nobody misses what they never read.
   - **Confirmed spam** — mail Gmail already labels SPAM goes to Bulk-clear.
   - **Phishing pre-filter** — a cheap signal scan (links + credential /
     urgency / payment phrases, brand/domain mismatches like a "Chase"
     email from a non-Chase domain) selects *only* the suspicious subset
     for Ember. Everything else never costs a token.
1. **Sender-first + batched passes** (above) classify what remains.
2. **Phishing pass** — Ember scam-checks just the pre-filtered subset
   (`prompts/phishing_check.txt`) and labels each **Safe / Suspicious /
   Dangerous** with a one-line, plain-English reason a non-technical user
   understands ("Looks like a fake bank email: it asks you to verify your
   password through a link"). Suspicious and Dangerous mail moves into the
   **Protect** group. Protect mail is **never auto-deleted** — the user
   sees the warning and decides.

Because rules 1–2 shrink the inbox for free, Ember reads only the smaller,
higher-risk remainder — cheaper *and* smarter.

## Self-learning — and what stays secret

The agent improves its own detection after every run (`src/learn.py`):
the human's confirmed decisions (real scams, real spam, false alarms)
retune signal weights within hard bounds, mine the messages detection
missed for new patterns, and capture confirmed-phish domains. Nobody
has to hand it new instructions — and learning only ever changes
scoring, never execution.

**Detection internals are confidential.** The signals, weights,
thresholds, phrase lists, blocklist and learning store are the
product's signatures — the part that makes detection work. Like every
serious anti-spam system, we describe *capabilities* publicly and never
the *parameters*: publishing the recipe would hand spammers the
evasion manual. User-facing explanations stay plain-language on
purpose ("this email has warning signs"), and the tuned production
rulebook + learning data live only on the user's machines — a public
release ships a sample rulebook, not the real one.

## Gmail filters — make an approval permanent

Approving a Bulk-clear group clears the backlog once. For the senders
behind it, the approval can also be made **permanent**: a Gmail filter
`from:<sender> → Delete it` makes Gmail itself delete all future mail from
that sender — zero ongoing API cost, no agent needed. Filters only act on
new incoming mail, so the one-time backlog clear still runs through the
Gmail layer; the filters handle everything after that.

`src/filters.py` builds the filter **plan** from an approved output
(`out/<mailbox-id>.json`). It creates nothing — planning is dry-run, and
actually creating filters stays behind the execution gate in
`src/triage.py` (`execute_approved`, whose dry-run report includes this
plan; execution is wired filter-first with verification as a hard gate,
and stays inert until the Gmail connector permits filter creation and the
user approves the Bulk-clear group).

Eligibility is deliberately narrow:

- The sender must be in **Bulk-clear**, *and* the verdict must come from a
  **deterministic rule** — never-opened or confirmed spam. Ember-judgment-
  only senders get no filter: a model's one-off opinion is not a permanent
  auto-delete rule.
- A sender with **any** message in **Protect** is vetoed entirely, even if
  other mail from them was rule-cleared. Scam mail needs eyes, never
  silent automation.
- Gmail caps filters per account, so the plan sorts worst offenders first
  (by cleared-message count) and applies a budget (`--max-filters`,
  default 20), reporting how many eligible senders were cut.

Each planned filter is a `users.settings.filters` resource —
`{"criteria": {"from": sender}, "action": {"addLabelIds": ["TRASH"]}}` — plus a plain-language summary ("Auto-delete all
future mail from X — you approved this sender for bulk-clear").

```bash
python3 -m src.filters --input out/mohan.json            # print the plan only
python3 -m src.filters --input out/mohan.json --write    # + write out/mohan.filters.json
python3 -m src.filters --input out/mohan.json --max-filters 5
```

## Family scale — one rulebook, every mailbox

The rulebook is defined **once** and is mailbox-independent. The family
runner (`src/family.py`) loads that single rulebook object and runs the
identical pipeline against every mailbox in `config/mailboxes.json`,
writing one private output file per mailbox to `out/<mailbox-id>.json`.

- Adding a family member = adding one mailbox entry. Zero new rules.
- **Privacy by design:** rules are shared, mail is not. Each mailbox's
  results stay in its own file, and each person approves their own
  Bulk-clear / Protect groups — nobody sees or decides over anyone
  else's email.
- Per-mailbox cost stays at a fraction of a cent in mock runs, which is
  the scale claim: inbox safety for a whole family inside one $10 cap.

## Weekly discovery (optional)

Cleanup should not sit idle on the same sender set. Each family run
also ranks the mailbox's high-volume senders that the run has **not**
already decided (no rule verdict, not in Bulk-clear or Protect) and
adds the top ones to that mailbox's output under `discovery` — pure
volume counting, $0, no model calls. Candidates are **proposals only**:
nothing is classified, grouped, or deleted; a sender joins a clearing
list only after the mailbox owner approves it. Turn it off in the
shared rulebook (`config/rulebook.json` → `discovery.enabled`), and
tune it there too (`top_n`, `min_messages`); with it off, outputs
simply carry `"discovery": null`.

## Architecture

```
messages ──► RULES ($0): spam label + never-opened ──► Bulk-clear
                  │        phishing pre-filter selects suspicious subset
                  ▼
             group by sender ──► sender-first pass (1–3 samples/sender)
                                      │ verdict propagates to all mail
                                      ▼
                         unknown remainder ──► batched pass (20/call,
                                      cached shared instructions)
                                      │
                                      ▼
             phishing pass (subset only) ──► Suspicious/Dangerous ──► Protect
                                      │
                                      ▼
          approval groups: Urgent / Action / Keep / Bulk-clear / Protect
                                      │
                                 ■ STOP — human approval ■
                                      │
                                      ▼
                    Gmail execution layer (existing, proven scripts)
                                      +
                    Gmail filter plan (src/filters.py): permanent
                    auto-delete filters for rule-cleared senders

family: config/mailboxes.json ──► ONE rulebook object ──► pipeline per
        mailbox ──► out/<mailbox-id>.json (private per mailbox)
```

| File | Role |
|---|---|
| `config/rulebook.json` | The ONE shared rulebook: never-opened threshold/window, spam handling, phishing signals, brand/domain hints, Safe/Suspicious/Dangerous wording |
| `config/mailboxes.json` | Family mailbox list (id, owner, source) — add a member by adding one entry |
| `prompts/sender_classify.txt` | Sender classification prompt (samples → one group + one-line reason, strict JSON) |
| `prompts/batch_triage.txt` | Batched triage prompt — cached SHARED INSTRUCTIONS block + 20-email batch section |
| `prompts/phishing_check.txt` | Scam-check prompt for the pre-filtered subset — Safe/Suspicious/Dangerous + plain-English reason, strict JSON |
| `src/rules.py` | Deterministic rules engine ($0): never-opened, confirmed spam, phishing pre-filter |
| `src/ember_client.py` | Ember clients: `MockEmberClient` (canned verdicts, $0) + `RealEmberClient` (live Meta Model API, `muse-ember-1.0`, injectable transport) |
| `src/run_mac.py` | Live entry point run on the user's Mac: dataset.json → full pipeline with `RealEmberClient` → results.json + cost trace |
| `src/export_dataset.py` | Dataset exporter: three Gmail CLI queries (base slice / spam / unread) merged into `src/dataset.json` in the pipeline's record shape |
| `src/cost_counter.py` | Token/cost ledger — JSONL trace, budget warn at $6, hard stop at $10, CLI spend summary |
| `src/triage.py` | Pipeline: rules → sender pass → batched pass → phishing pass → approval groups → STOP |
| `src/family.py` | Family runner: one rulebook object, pipeline per mailbox, private output per mailbox |
| `src/mock_data.py` | Built-in mock mailboxes (mohan + wife) exercising every rule and pass |
| `src/gmail_layer.py` | Thin adapter over the proven scripts in `~/workspace/email-clearing/` — execution only, dry-run by default |
| `src/filters.py` | Gmail filter plan builder + dry-run CLI: permanent auto-delete filters for rule-cleared Bulk-clear senders (Protect vetoed, budget-capped) |
| `tests/test_cost_counter.py` | Unit tests for the pricing math and budget guard |
| `tests/test_rules.py` | Unit tests for the rules engine (thresholds, spam, pre-filter) |
| `tests/test_family.py` | Unit tests for the family runner (one rulebook, separated outputs) |
| `tests/test_filters.py` | Unit tests for the filter plan (eligibility, Protect veto, dedupe, budget, resource shape, CLI dry-run) |
| `tests/test_real_client.py` | Unit tests for `RealEmberClient` against a fake transport in the verified live response shape (request shape, usage→cost, error paths, key hygiene) |

## Budget

| Item | Est. | Actual |
|---|---|---|
| Sender classification (~2,000 senders) | $0.25 | |
| Batched triage of unknown mail | $3–$5 | |
| Testing / retries reserve | $1–$2 | |
| Demo-run re-run (for the trace) | $0.50 | |
| **Total (must stay ≤ $10.00)** | **$4–$6 target** | **$0.102736 actual — live run Nov 25, 2026: 650 messages classified in 172 trace calls (Bulk-clear 557 · Keep 77 · Action 9 · Urgent 7 · Protect 0); the sender-first design beat the $4–$6 target** |

Ember pricing (verified against Meta's pricing page at application time
and confirmed live by the Nov 24, 2026 Mac smoke tests — 54 in / 385 out
tokens billed exactly at these rates):

- Requests ≤ 200K input tokens: **$0.10 / 1M input**, **$0.004 / 1M cached
  input**, **$0.50 / 1M output**
- Any request whose input exceeds 200K tokens reprices the **whole request**
  to $0.30 / $0.012 / $1.50 — the batching design exists to never cross this.

Every call is logged to a JSONL trace (timestamp, purpose, tokens
in/cached/out, cost, running total). The ledger warns at **$6** and raises a
hard-stop exception at **$10**.

## Setup

```bash
# Python 3, standard library only — nothing to install.
export MODEL_API_KEY="..."   # set locally / in your secret store.
                             # NEVER hardcode the key, never commit it.
```

The API key is read from the `MODEL_API_KEY` environment variable only
(`src/run_mac.py` can also prompt for it with hidden input). It is used
solely as the API bearer header — it never appears in the cost trace, the
results files, error messages, or any log.

## Run in mock mode (zero cost, works today)

```bash
cd ember-triage-agent
python3 -m src.triage            # demo run on the built-in mock mailbox
python3 -m src.family            # one rulebook, two mock mailboxes -> out/*.json
python3 -m src.filters --input out/mohan.json   # dry-run Gmail filter plan (creates nothing)
python3 -m unittest discover tests
python3 -m src.cost_counter trace.jsonl   # spend summary vs the $10 cap
```

Mock mode uses `MockEmberClient` — canned verdicts, simulated token counts,
**no network calls of any kind**. The pipeline runs end to end and stops at
the human-approval gate, exactly like the real run will.

## Running live (Mac)

Acceptance landed Nov 23 and the $10 credits are live. `RealEmberClient`
is wired to the Meta Model API (model `muse-ember-1.0`) — but **live
calls run from the user's Mac, not the build VM**: the VM's network egress
to api.meta.ai is blocked (proxy 403), while the Mac reaches it fine
(verified with smoke tests on Nov 24, 2026).

The flow:

1. **Export the dataset** on the build side (`python3 -m
   src.export_dataset`, see "Dataset exporter" below) and copy this whole
   project folder to the Mac.
2. **Run the pipeline on the Mac:**

   ```bash
   cd ember-triage-agent
   python3 src/run_mac.py                      # src/dataset.json -> src/results.json
   python3 src/run_mac.py --input inbox.json --out run1.json
   ```

   `run_mac.py` prompts for the API key with hidden input if
   `MODEL_API_KEY` is not already in the environment, runs the full
   pipeline (rules → sender pass → batched triage → phishing pass) with
   `RealEmberClient`, and enforces the ledger's **$6 warn / $10
   hard-stop**. It writes the results JSON (approval groups, per-message
   reasons, rule verdicts, phishing labels, per-call usage, total spend)
   plus a `.trace.jsonl` cost trace next to it — and stops at the
   approval gate, exactly like mock mode.
3. **Send the results back** (results JSON + trace) for review. Nothing
   executes against the mailbox until a human approves groups and the
   Gmail execution layer runs the approved actions only.

Two live-verified facts the client is built around:

- **Ember is a reasoning model.** Its reasoning tokens consume the
  max_tokens budget and are billed as output (they are already inside
  `completion_tokens` — never counted twice). With max_tokens=60 the
  smoke test returned null content (finish_reason `length`); with 500 it
  answered properly. The client's defaults are generous and named in
  `src/ember_client.py`: sender classify ≥ 800, batch triage ≥ 4000,
  phishing check ≥ 1200.
- **Usage shape** (per call): `prompt_tokens`, `completion_tokens`, plus
  `prompt_tokens_details.cached_tokens` — fed straight into the cost
  ledger at $0.10 / $0.004 / $0.50 per 1M (≤200K tier).

### Dataset exporter

`src/export_dataset.py` builds `src/dataset.json` — the message records
of the real inbox, in exactly the field shape the pipeline already uses
(`src/triage.py`'s `Message`) — from three Gmail CLI queries
(`hatch_gws_cli gmail +triage`):

```bash
python3 -m src.export_dataset            # -> src/dataset.json
python3 -m src.export_dataset --cap-a 500 --cap-b 150 --cap-c 500
```

The CLI's triage view returns id / from / subject / snippet / dates but
**no labels and no read state**, so both are derived from *which query*
returned the message:

| Query | Derives |
|---|---|
| A: `newer_than:180d` (cap 500) | the base slice |
| B: `in:spam` (cap 150) | these messages get `labels: ["SPAM"]` |
| C: `is:unread newer_than:180d` (cap 500) | id set → `opened_count` 0 if in the set, else 1 |

Records merge by id (a message in both A and B keeps its SPAM label).
`sender` is the bare lowercased address from the From header; `date` is
the user-local send date; snippets are HTML-unescaped, stripped of
invisible preheader filler, and capped at 300 chars. A message with no
parseable From (one exists in the real spam) lands in an
`unknown-sender` bucket. If a query hits the connector rate limit,
fetching stops and the exporter builds — and reports — from whatever
succeeded.

**Slice-scope honesty:** the export is a *bounded slice* (default caps
above), not the whole 128k inbox. Sender counts, never-opened verdicts,
and every statistic computed over `dataset.json` describe this slice
only. The slice exported Nov 24, 2026: **650 unique messages, 262
senders** (500 base + 150 spam-only; 478 unread). Over that slice the
deterministic rules decide **329 messages for $0** (179 never-opened +
150 confirmed spam) and select 22 phishing candidates; the projected
live run is 84 Ember calls (77 sender + 6 batch + 1 phishing) ≈
**$0.022**.

```json
{
  "messages": [
    {
      "id": "gmail-message-id",
      "sender": "deals@shop.example",
      "subject": "50% OFF EVERYTHING",
      "snippet": "Today only — biggest sale of the year…",
      "date": "2026-11-22",
      "labels": ["INBOX", "UNREAD"],
      "opened_count": 0
    }
  ]
}
```

| Field | Meaning |
|---|---|
| `id` | Gmail message id (echoed back in verdicts) |
| `sender` | From address (sender-first pass groups on this) |
| `subject`, `snippet` | As shown in Gmail; the only content Ember reads |
| `date` | ISO date `YYYY-MM-DD` (never-opened rule's 180-day window) |
| `labels` | Gmail labels; `"SPAM"` triggers the confirmed-spam rule |
| `opened_count` | How often the user has opened this message (never-opened rule) |

A bare JSON list of the same records (no wrapping object) is also
accepted by `run_mac.py`.

## Submission checklist (due Dec 2, 2026, 9:00 PM ET)

- [ ] Public GitHub repository
- [ ] 3-minute demo video (see `DEMO.md`)
- [ ] Prompt/token trace proving total Ember spend ≤ $10 (the JSONL ledger)
- [ ] README updated with the final real numbers (cleared tally + actual spend)
- [ ] Submit early afternoon CT on Dec 2 — do not ride the deadline
