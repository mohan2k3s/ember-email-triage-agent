"""Triage pipeline.

Flow (per the build plan + the smart layer):
  0. Deterministic rules ($0, src/rules.py, shared rulebook):
       - Gmail SPAM label        -> Bulk-clear (confirmed spam)
       - never-opened sender     -> Bulk-clear (user never reads them)
       - phishing pre-filter     -> selects the suspicious subset for pass 3
  1. Sender-first pass: classify 1–3 samples per sender; the verdict
     propagates to ALL of that sender's messages.
  2. Batched pass: "unknown" mail — senders with a single message (not worth
     a dedicated sender call) — classified in chunks of 20 with the cached
     shared-instructions prompt.
  3. Phishing pass: the pre-filtered suspicious subset is scam-checked by
     Ember. Suspicious / Dangerous verdicts MOVE the message into the
     Protect group with a plain-language reason. Safe verdicts keep their
     pass 1–2 group. Protect mail is never auto-deleted.
  4. Collect the five approval groups and STOP. Nothing executes here —
     execution only happens in gmail_layer after explicit human approval.
     An approved Bulk-clear can also be made permanent as Gmail filters
     (src/filters.py) — see execute_approved's dry-run report.

Dry-run / mock by default: `python -m src.triage` runs the whole pipeline on
the built-in mock mailbox (src/mock_data.py, mailbox "mohan") with
MockEmberClient and a temp trace file.
"""

from __future__ import annotations

import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from .cost_counter import CostLedger
from .ember_client import GROUPS, EmberAPIError, MockEmberClient, Verdict
from .filters import DEFAULT_MAX_FILTERS, _sender_address, build_filter_plan
from .intents import extract_deadline, tag_intents, top_offenders
from .risk import extract_iocs
from .rules import RuleOutcome, Rulebook, _parse_date, apply_rules, load_rulebook
from .ttl import ttl_report

BATCH_SIZE = 20          # emails per batched-triage call (build plan)
SAMPLES_PER_SENDER = 3   # samples used for the sender-first pass
PHISHING_CHUNK_SIZE = 10  # candidates per phishing call (see Pass 3 note)


@dataclass
class Message:
    id: str
    sender: str
    subject: str = ""
    snippet: str = ""
    date: str = ""                       # ISO date, e.g. "2026-11-22"
    labels: tuple = ()                   # Gmail labels, e.g. ("SPAM",)
    opened_count: int = 0                # how often the user opened this mail

    def as_dict(self) -> dict:
        return {"id": self.id, "sender": self.sender, "subject": self.subject,
                "snippet": self.snippet, "date": self.date,
                "labels": list(self.labels), "opened_count": self.opened_count}


@dataclass
class ApprovalGroups:
    """The pipeline's output: message ids per group, with reasons.

    This object is what gets shown to the human. The pipeline STOPS here.
    """
    groups: dict[str, list[str]] = field(
        default_factory=lambda: {g: [] for g in GROUPS})
    reasons: dict[str, str] = field(default_factory=dict)  # message id -> reason
    sender_verdicts: dict[str, Verdict] = field(default_factory=dict)
    rule_verdicts: dict[str, str] = field(default_factory=dict)   # id -> rule name
    phishing_labels: dict[str, str] = field(default_factory=dict)  # id -> Safe/Suspicious/Dangerous
    risk_scores: dict[str, int] = field(default_factory=dict)     # candidate id -> weighted risk score
    risk_signals: dict[str, list[str]] = field(default_factory=dict)  # candidate id -> signal names
    iocs: dict[str, list[str]] = field(                           # Ember-confirmed Dangerous indicators
        default_factory=lambda: {"domains": [], "urls": []})
    ttl_labels: dict[str, str] = field(default_factory=dict)      # id -> TTL-24h / TTL-7d / TTL-30d
    ttl_expired: list[str] = field(default_factory=list)          # ids already past their TTL window
    intents: dict[str, list[str]] = field(default_factory=dict)   # id -> intent tags (non-empty only)
    action_items: list[dict] = field(default_factory=list)        # {"id", "deadline"} from Action/Urgent
    top_offenders: list[dict] = field(default_factory=list)       # Bulk-clear senders, worst first

    def add(self, message_id: str, verdict: Verdict) -> None:
        self.groups[verdict.group].append(message_id)
        self.reasons[message_id] = verdict.reason

    def move(self, message_id: str, new_group: str, reason: str) -> None:
        """Move a message from whichever group holds it into a new group
        (used by the phishing pass to pull scam-suspects into Protect)."""
        for ids in self.groups.values():
            if message_id in ids:
                ids.remove(message_id)
                break
        self.groups[new_group].append(message_id)
        self.reasons[message_id] = reason

    def counts(self) -> dict[str, int]:
        return {g: len(ids) for g, ids in self.groups.items()}

    def render(self) -> str:
        lines = ["=== APPROVAL GROUPS (nothing has been acted on) ==="]
        for g in GROUPS:
            ids = self.groups[g]
            lines.append(f"\n{g}: {len(ids)} message(s)")
            for mid in ids[:10]:
                lines.append(f"  - {mid}: {self.reasons.get(mid, '')}")
            if len(ids) > 10:
                lines.append(f"  … and {len(ids) - 10} more")
        return "\n".join(lines)


def group_by_sender(messages: list[Message]) -> dict[str, list[Message]]:
    by_sender: dict[str, list[Message]] = {}
    for m in messages:
        by_sender.setdefault(m.sender.lower(), []).append(m)
    return by_sender


def run_triage(messages: list[Message], client=None,
               ledger: CostLedger | None = None,
               rulebook: Rulebook | None = None,
               blocklist=None, learning=None) -> ApprovalGroups:
    """Run rules -> sender-first -> batched -> phishing. Returns groups.

    Makes NO changes to any mailbox. Every (mock or real) Ember call is
    recorded in the ledger, which enforces the $10 hard cap. The SAME
    rulebook object can be shared across mailboxes (see src/family.py).
    """
    client = client or MockEmberClient()
    if ledger is None:
        tmp = Path(tempfile.mkdtemp()) / "trace.jsonl"
        ledger = CostLedger(tmp)
    if rulebook is None:
        rulebook = load_rulebook()

    result = ApprovalGroups()

    # --- Pass 0: deterministic rules ($0 — decided before any Ember call) --
    outcome: RuleOutcome = apply_rules(messages, rulebook,
                                       blocklist=blocklist,
                                       learning=learning)
    for mid, cand in outcome.candidates.items():
        result.risk_scores[mid] = cand.risk_score
        result.risk_signals[mid] = cand.risk_signals
    for mid, rv in outcome.bulk_clear.items():
        result.add(mid, Verdict(rv.group, rv.reason))
        result.rule_verdicts[mid] = rv.rule
    decided = set(outcome.bulk_clear)
    rest = [m for m in messages if m.id not in decided]
    by_id = {m.id: m for m in messages}

    # --- Pass 1: sender-first -------------------------------------------
    # Senders with 2+ messages earn a dedicated classification call (the
    # verdict then propagates for free). Singletons fall to the batched
    # pass, where they share one call with 19 other emails.
    unknown: list[Message] = []
    for sender, msgs in group_by_sender(rest).items():
        samples = [m.as_dict() for m in msgs[:SAMPLES_PER_SENDER]]
        if len(msgs) < 2 or not samples:
            unknown.extend(msgs)
            continue
        try:
            verdict, usage = client.classify_sender(sender, samples)
        except EmberAPIError:
            # One bad sender must not abort the whole run (seen live
            # Nov 25, 2026): fall back to the batched pass for this
            # sender's mail instead of crashing.
            unknown.extend(msgs)
            continue
        ledger.record(f"sender_classify:{sender}", usage.input_tokens,
                      usage.cached_input_tokens, usage.output_tokens)
        result.sender_verdicts[sender] = verdict
        for m in msgs:  # verdict propagates to all of this sender's mail
            result.add(m.id, verdict)

    # --- Pass 2: batched triage for unknown mail -------------------------
    for i in range(0, len(unknown), BATCH_SIZE):
        chunk = unknown[i:i + BATCH_SIZE]
        _batch_chunk(client, ledger, chunk, result, str(i // BATCH_SIZE))

    # --- Pass 3: phishing check over the pre-filtered subset -------------
    # Only the suspicious subset costs Ember tokens. Suspicious/Dangerous
    # MOVE into Protect (never auto-deleted); Safe keeps its earlier group.
    candidates = [by_id[mid] for mid in outcome.candidates]
    risk_details = {mid: cand.risk_detail
                    for mid, cand in outcome.candidates.items()}
    for i in range(0, len(candidates), PHISHING_CHUNK_SIZE):
        chunk = candidates[i:i + PHISHING_CHUNK_SIZE]
        _phishing_chunk(client, ledger, chunk, result,
                        str(i // PHISHING_CHUNK_SIZE),
                        risk_details=risk_details)

    # Blocklist enrichment (detection spec): indicators from the mail
    # Ember confirmed Dangerous — recorded in the results, and the
    # runner folds the domains into blocklist.json for future scoring.
    # Enrichment never deletes anything by itself.
    dangerous = [mid for mid, label in result.phishing_labels.items()
                 if label == "Dangerous"]
    result.iocs = extract_iocs(by_id, dangerous)

    # --- Enrichment (feature suite, $0): TTL windows, intent tags, ----
    # --- extracted deadlines, and the Top Offenders report. -----------
    result.ttl_labels, result.ttl_expired = ttl_report(messages,
                                                       _parse_date)
    for m in messages:
        tags = tag_intents(m)
        if tags:
            result.intents[m.id] = tags
    for group in ("Urgent", "Action"):
        for mid in result.groups.get(group, []):
            deadline = extract_deadline(by_id[mid])
            if deadline:
                result.action_items.append(
                    {"id": mid, "deadline": deadline})
    result.top_offenders = top_offenders(result.groups, by_id)

    return result


def _batch_chunk(client, ledger, chunk, result, tag, errors=None):
    """One batched-triage call with bisect-on-failure: a failed chunk is
    split in half and retried, down to single emails. (Live, Nov 25 2026:
    one 20-email chunk failed outright — truncation or a missing verdict
    id — and the all-or-nothing fallback parked all 20 in Keep.) A single
    email that still fails is KEPT for manual review, never bulk-cleared
    on a failure; the error is appended to `errors` when given."""
    try:
        verdicts, usage = client.batch_triage([m.as_dict() for m in chunk])
    except EmberAPIError as e:
        if len(chunk) > 1:
            mid = len(chunk) // 2
            _batch_chunk(client, ledger, chunk[:mid], result,
                         f"{tag}a", errors)
            _batch_chunk(client, ledger, chunk[mid:], result,
                         f"{tag}b", errors)
        else:
            result.add(chunk[0].id, Verdict(
                "Keep", "Ember call failed; kept for manual review."))
            if errors is not None:
                errors.append((chunk[0].id, str(e)))
        return
    ledger.record(f"batch_triage:{tag}", usage.input_tokens,
                  usage.cached_input_tokens, usage.output_tokens)
    for m in chunk:
        result.add(m.id, verdicts[m.id])


def _phishing_chunk(client, ledger, chunk, result, tag, errors=None,
                    risk_details=None):
    """One phishing-check call with bisect-on-failure, same pattern as
    _batch_chunk. (Live, Nov 25 2026: the original single call over all
    candidates truncated twice and killed the run; the chunked version's
    chunks still failed all-or-nothing, leaving every candidate
    "Unchecked".) A single email that still fails is labeled "Unchecked"
    and keeps its earlier group — never Protect, never Bulk-clear, on a
    failure; the error is appended to `errors` when given. When
    `risk_details` maps a message id to its deterministic risk-signal
    summary (src/risk.py), it rides along in the prompt dict so Ember
    judges WITH the technical signals, not instead of them."""
    dicts = []
    for m in chunk:
        d = m.as_dict()
        if risk_details and risk_details.get(m.id):
            d["signals"] = risk_details[m.id]
        dicts.append(d)
    try:
        verdicts, usage = client.check_phishing(dicts)
    except EmberAPIError as e:
        if len(chunk) > 1:
            mid = len(chunk) // 2
            _phishing_chunk(client, ledger, chunk[:mid], result,
                            f"{tag}a", errors)
            _phishing_chunk(client, ledger, chunk[mid:], result,
                            f"{tag}b", errors)
        else:
            result.phishing_labels[chunk[0].id] = "Unchecked"
            if errors is not None:
                errors.append((chunk[0].id, str(e)))
        return
    ledger.record(f"phishing_check:{tag}", usage.input_tokens,
                  usage.cached_input_tokens, usage.output_tokens)
    for m in chunk:
        pv = verdicts[m.id]
        result.phishing_labels[m.id] = pv.label
        if pv.label in ("Suspicious", "Dangerous"):
            result.move(m.id, "Protect", pv.reason)


def execute_approved(groups: ApprovalGroups, approved_groups: list[str],
                       gmail_layer, dry_run: bool = False,
                       messages: list[Message] | None = None,
                       max_filters: int = DEFAULT_MAX_FILTERS) -> dict | None:
    """Execution gate — the ONLY path from verdicts to mailbox actions.

    Must be called explicitly, after a human has reviewed `groups` and named
    the groups to act on. This function is never called by run_triage.
    Protect is NEVER executable — scam-suspects are warnings, not deletions
    (approving it raises ValueError).

    Dry run (dry_run=True) changes nothing and returns a report dict. For an
    approved Bulk-clear group it includes the Gmail FILTER PLAN built by
    src/filters.py — the permanent auto-delete filters for the senders the
    deterministic rules cleared (never-opened / confirmed spam only;
    Protect senders are vetoed inside the builder).

    Real execution (dry_run=False, configured Nov 25, 2026 from the user's
    Gmail-filter setup guide) acts per Bulk-clear SENDER, in a hard order:

      1. A sender with ANY message in Protect is vetoed entirely — no
         filter, no trash (their mail gets eyes, not automation).
      2. For a filter-eligible sender (deterministic-rule verdicts only):
         the auto-delete filter is created via gmail_layer — or confirmed
         already existing — and VERIFIED in the account's filter list
         BEFORE anything is deleted. If creation/verification fails, that
         sender's backlog is NOT trashed; the failure is reported.
      3. Only then is the sender's existing backlog trashed
         (gmail_layer.trash_sender). Filters cover future mail; the trash
         covers the backlog — filter first, so nothing new can land in
         the inbox in the gap.
      4. Ember-judgment-only senders get NO permanent filter (a model's
         one-off opinion is not an auto-delete rule): their approved
         backlog is trashed once, and nothing more.

    Only Bulk-clear has an execution action; naming any other group for
    real execution raises ValueError. `messages` (the mailbox's Message
    list) is required in both modes, since ApprovalGroups carries ids,
    not senders. Returns a per-sender report dict.
    """
    if "Protect" in approved_groups:
        raise ValueError(
            "Protect is never executable — scam-suspects are warnings "
            "for the user to read, not deletions.")
    if dry_run:
        report: dict = {"dry_run": True,
                        "approved_groups": list(approved_groups),
                        "filter_plan": None,
                        "note": "Dry run — nothing was executed or created."}
        if "Bulk-clear" in approved_groups:
            if messages is None:
                raise ValueError(
                    "dry-run filter plan needs `messages` (sender data); "
                    "ApprovalGroups alone carries only message ids")
            output = {"groups": groups.groups,
                      "rule_verdicts": groups.rule_verdicts,
                      "messages": {m.id: m.as_dict() for m in messages}}
            report["filter_plan"] = build_filter_plan(
                output, max_filters=max_filters)
        return report

    unsupported = [g for g in approved_groups if g != "Bulk-clear"]
    if unsupported:
        raise ValueError(
            f"No execution action is defined for groups: {unsupported}. "
            "Only Bulk-clear executes (filters + backlog trash); the "
            "other groups are for the user to read and act on himself.")
    if gmail_layer is None:
        raise ValueError("Real execution needs a gmail_layer.")
    if messages is None:
        raise ValueError(
            "Real execution needs `messages` (sender data); "
            "ApprovalGroups alone carries only message ids")

    by_id = {m.id: m for m in messages}
    output = {"groups": groups.groups,
              "rule_verdicts": groups.rule_verdicts,
              "messages": {m.id: m.as_dict() for m in messages}}
    plan = build_filter_plan(output, max_filters=max_filters)
    planned = {spec["sender"].lower() for spec in plan["filters"]}

    # Protect veto — sender level, for BOTH filters and trashing: a
    # sender-level trash would also delete their Protect mail unread.
    protect_senders = {_sender_address(by_id[mid].sender).lower()
                       for mid in groups.groups.get("Protect", [])
                       if mid in by_id}

    counts: dict[str, int] = {}
    display: dict[str, str] = {}
    for mid in groups.groups.get("Bulk-clear", []):
        if mid not in by_id:
            continue
        addr = _sender_address(by_id[mid].sender)
        counts[addr.lower()] = counts.get(addr.lower(), 0) + 1
        display[addr.lower()] = addr
    order = sorted(counts, key=lambda a: (-counts[a], a))

    senders: list[dict] = []
    vetoed: list[str] = []
    for key in order:
        addr = display[key]
        if key in protect_senders:
            vetoed.append(addr)
            continue
        entry: dict = {"sender": addr, "messages": counts[key]}
        if key in planned:
            existing = gmail_layer.find_delete_filter(addr)
            if existing is not None:
                entry["filter"] = "existing"
                entry["filter_id"] = existing.get("id")
            else:
                created = gmail_layer.create_delete_filter(
                    addr, dry_run=False)
                if not created.get("verified"):
                    entry["filter"] = "failed"
                    entry["error"] = ("Filter create/verify failed — "
                                      "backlog NOT trashed for this "
                                      "sender.")
                    entry["create_result"] = created
                    senders.append(entry)
                    continue
                entry["filter"] = "created"
                entry["filter_id"] = created.get("filter_id")
        else:
            entry["filter"] = "not_eligible"
        trashed = gmail_layer.trash_sender(addr, dry_run=False)
        entry["trashed"] = trashed.get("returncode") == 0
        if not entry["trashed"]:
            entry["trash_result"] = trashed
        senders.append(entry)

    return {"dry_run": False, "approved_groups": list(approved_groups),
            "filter_plan": plan,
            "protect_vetoed_senders": vetoed,
            "senders": senders,
            "note": "Executed per sender: filter created/confirmed and "
                    "verified BEFORE that sender's backlog was trashed. "
                    "Protect senders were vetoed entirely."}


# --- Demo / mock entry point ------------------------------------------------

def main() -> int:
    from .mock_data import messages_for  # local import: avoids a cycle

    trace = Path(tempfile.mkdtemp()) / "trace.jsonl"
    ledger = CostLedger(trace)
    result = run_triage(messages_for("mohan"),
                        client=MockEmberClient(), ledger=ledger)
    print(result.render())
    print()
    print(ledger.summary())
    print(f"\nTrace file (demo): {trace}")
    print("\n■ STOP — awaiting human approval. No messages were acted on.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
