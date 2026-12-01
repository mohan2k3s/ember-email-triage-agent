"""Family runner — one rulebook, every mailbox.

Loads the ONE shared rulebook (config/rulebook.json) a single time and runs
the full triage pipeline against each mailbox listed in
config/mailboxes.json, writing one approval-group file per mailbox to
out/<mailbox-id>.json.

Privacy by design:
  * The rulebook is shared. Mail is NOT. Each mailbox is processed in
    isolation, its output file contains only its own messages, and each
    owner approves their own Bulk-clear / Protect groups.
  * Adding a family member = adding one entry to config/mailboxes.json.
    Zero new rules, zero code changes.

Mock mode: entries with "source": "mock" use the built-in sample sets in
src/mock_data.py. `python -m src.family` therefore demonstrates one rulebook
protecting two mailboxes for $0 (simulated spend is logged per mailbox).

An entry may instead carry an inline "messages" list (dicts in Message
field shape) — used by tests and handy for one-off runs.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from .cost_counter import CostLedger
from .discovery import build_discovery_report, normalize_sender
from .ember_client import MockEmberClient
from .rules import Rulebook, load_rulebook
from .triage import Message, run_triage

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MAILBOXES_PATH = PROJECT_ROOT / "config" / "mailboxes.json"
DEFAULT_OUT_DIR = PROJECT_ROOT / "out"


def load_mailboxes(path: str | Path | None = None) -> list[dict]:
    p = Path(path) if path else DEFAULT_MAILBOXES_PATH
    data = json.loads(p.read_text(encoding="utf-8"))
    return data["mailboxes"]


def _messages_for_entry(entry: dict) -> list[Message]:
    if "messages" in entry:  # inline messages (tests / one-off runs)
        return [Message(**m) for m in entry["messages"]]
    if entry.get("source") == "mock":
        from .mock_data import messages_for  # local import: avoids a cycle
        return messages_for(entry["id"])
    raise ValueError(
        f"mailbox {entry.get('id')!r}: unsupported source "
        f"{entry.get('source')!r} (live Gmail source lands with the "
        f"live build; use 'mock' or inline 'messages' until then)")


def process_mailbox(entry: dict, rulebook: Rulebook, out_dir: Path,
                    client=None) -> dict:
    """Run the pipeline for ONE mailbox with the shared rulebook object and
    write its private output file. Returns the output dict."""
    messages = _messages_for_entry(entry)
    trace = Path(tempfile.mkdtemp()) / f"trace-{entry['id']}.jsonl"
    ledger = CostLedger(trace)
    result = run_triage(messages, client=client or MockEmberClient(),
                        ledger=ledger, rulebook=rulebook)

    # Weekly discovery (src/discovery.py): propose this mailbox's next
    # high-volume senders for the owner's approval. "Already decided" =
    # senders this run passed a clearing/protection judgment on — a rule
    # verdict, or any message in the Bulk-clear or Protect groups.
    # (Every message lands in SOME group, so group membership alone
    # cannot be the test; senders the Ember passes only filed under
    # Keep / Action / Urgent are precisely the undecided pool discovery
    # ranks. Protect senders are decided by definition and are never
    # proposed for clearing.) This mailbox's messages only — the privacy
    # model is unchanged. None when the rulebook toggle is off.
    by_id = {m.id: m for m in messages}
    decided_senders = {
        normalize_sender(by_id[mid].sender)
        for mid in result.rule_verdicts if mid in by_id}
    for group in ("Bulk-clear", "Protect"):
        decided_senders.update(
            normalize_sender(by_id[mid].sender)
            for mid in result.groups.get(group, []) if mid in by_id)
    discovery = build_discovery_report(messages, decided_senders, rulebook)

    output = {
        "mailbox_id": entry["id"],
        "owner": entry.get("owner", entry["id"]),
        "rulebook_version": rulebook.version,
        "message_count": len(messages),
        "groups": result.groups,
        "messages": {m.id: m.as_dict() for m in messages},
        "reasons": result.reasons,
        "rule_verdicts": result.rule_verdicts,
        "phishing_labels": result.phishing_labels,
        "risk_scores": result.risk_scores,
        "risk_signals": result.risk_signals,
        "iocs": result.iocs,
        "ttl_labels": result.ttl_labels,
        "ttl_expired": result.ttl_expired,
        "intents": result.intents,
        "action_items": result.action_items,
        "top_offenders": result.top_offenders,
        "discovery": discovery,
        "simulated_spend_usd": round(ledger.total_usd, 6),
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{entry['id']}.json"
    path.write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")
    return output


def run_family(rulebook: Rulebook | None = None,
               mailboxes: list[dict] | None = None,
               out_dir: str | Path | None = None) -> dict[str, dict]:
    """Process every mailbox with ONE rulebook object.

    The rulebook is loaded at most once here and the identical object is
    handed to every mailbox's pipeline run — that is the family-scale
    claim, in code. Returns {mailbox_id: output dict}.
    """
    rulebook = rulebook if rulebook is not None else load_rulebook()
    mailboxes = mailboxes if mailboxes is not None else load_mailboxes()
    out = Path(out_dir) if out_dir else DEFAULT_OUT_DIR
    return {entry["id"]: process_mailbox(entry, rulebook, out)
            for entry in mailboxes}


def main() -> int:
    outputs = run_family()
    print("=== FAMILY RUN — one rulebook, every mailbox ===")
    for mailbox_id, output in outputs.items():
        counts = {g: len(ids) for g, ids in output["groups"].items()}
        summary = ", ".join(f"{g} {n}" for g, n in counts.items() if n)
        print(f"\n{output['owner']} ({mailbox_id}): "
              f"{output['message_count']} messages")
        print(f"  {summary}")
        print(f"  simulated spend: ${output['simulated_spend_usd']:.4f}")
        print(f"  output: out/{mailbox_id}.json (private to this mailbox)")
    print("\n■ STOP — each owner approves their own groups. "
          "No messages were acted on.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
