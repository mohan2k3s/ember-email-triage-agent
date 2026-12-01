"""Mac runner — the LIVE entry point, run on the user's Mac.

Why a separate runner: the build VM's network egress to api.meta.ai is
blocked (proxy 403), while the user's Mac reaches the API fine (verified
Nov 24, 2026). So the live pipeline runs here, on the Mac:

    python3 src/run_mac.py                     # dataset.json -> results.json
    python3 src/run_mac.py --input inbox.json --out run1.json

What it does:
  1. Gets the API key: MODEL_API_KEY env var if set, otherwise a hidden
     getpass prompt. The key is used only as the bearer header — it is
     never written to disk, the results file, or the cost trace.
  2. Loads message records from the dataset JSON (schema: see README,
     "Running live (Mac)").
  3. Runs the FULL pipeline with RealEmberClient:
     rules ($0) -> sender-first pass -> batched triage -> phishing pass.
  4. Every Ember call is recorded in the cost ledger (a JSONL trace next
     to the results file), which WARNS at $6 and HARD-STOPS at $10 — the
     hackathon cap, testing included. A hard stop aborts the run and the
     partial trace still shows exactly what was spent.
  5. Writes the results JSON: approval groups, per-message reasons,
     rule verdicts, phishing labels, per-call usage, total spend.
     Prints a summary and STOPS — nothing is executed against any
     mailbox; a human still approves every group.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from pathlib import Path

# Allow running both as `python3 -m src.run_mac` and `python3 src/run_mac.py`.
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from src.cost_counter import BudgetExceededError, CostLedger
    from src.ember_client import RealEmberClient
    from src.learn import load_learning
    from src.rules import load_rulebook
    from src.triage import Message, run_triage
else:
    from .cost_counter import BudgetExceededError, CostLedger
    from .ember_client import RealEmberClient
    from .learn import load_learning
    from .rules import load_rulebook
    from .triage import Message, run_triage

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_DATASET = SCRIPT_DIR / "dataset.json"
DEFAULT_OUT = SCRIPT_DIR / "results.json"


def load_dataset(path: Path) -> list[Message]:
    """Load message records from a dataset JSON file.

    Accepts either a bare list of message dicts or an object with a
    "messages" list. Each record uses the Message fields: id, sender,
    subject, snippet, date, labels, opened_count.
    """
    data = json.loads(path.read_text(encoding="utf-8"))
    records = data["messages"] if isinstance(data, dict) else data
    messages = []
    for r in records:
        messages.append(Message(
            id=r["id"],
            sender=r["sender"],
            subject=r.get("subject", ""),
            snippet=r.get("snippet", ""),
            date=r.get("date", ""),
            labels=tuple(r.get("labels", ())),
            opened_count=r.get("opened_count", 0),
        ))
    return messages


def run(dataset_path: Path, out_path: Path) -> dict:
    api_key = os.environ.get("MODEL_API_KEY")
    if not api_key:
        api_key = getpass.getpass(
            "Meta Model API key (hidden, not stored): ").strip()
    if not api_key:
        raise SystemExit("No API key provided — aborting before any call.")

    messages = load_dataset(dataset_path)
    trace_path = out_path.with_suffix(".trace.jsonl")
    ledger = CostLedger(trace_path)  # defaults: warn $6, hard-stop $10
    client = RealEmberClient(api_key=api_key)

    # Blocklist enrichment loop: domains from earlier Ember-confirmed
    # Dangerous mail (blocklist.json next to the dataset, if any) raise
    # the risk score of future mail from those domains. Scoring only —
    # the blocklist never deletes anything by itself.
    blocklist_path = dataset_path.parent / "blocklist.json"
    blocklist: set[str] = set()
    if blocklist_path.exists():
        blocklist = {str(d).lower() for d in
                     json.loads(blocklist_path.read_text(
                         encoding="utf-8")).get("domains", [])}

    # Self-learning store (src/learn.py): retuned weights, learned
    # patterns and confirmed-phish domains from earlier runs' human
    # decisions. Scoring only — learning never executes anything.
    learning = load_learning(dataset_path.parent / "learning.json")
    blocklist |= {str(d).lower()
                  for d in learning.get("phish_domains", [])}
    if learning.get("learned_phrases") or \
            learning.get("weight_multipliers"):
        print(f"Learning store active: "
              f"{len(learning.get('learned_phrases', []))} learned "
              f"pattern(s), {len(learning.get('weight_multipliers', {}))} "
              f"retuned signal(s).")

    result = run_triage(messages, client=client, ledger=ledger,
                        rulebook=load_rulebook(), blocklist=blocklist,
                        learning=learning)

    if result.iocs.get("domains"):
        merged = sorted(blocklist | set(result.iocs["domains"]))
        blocklist_path.write_text(
            json.dumps({"domains": merged}, indent=2) + "\n",
            encoding="utf-8")
        print(f"Blocklist: {len(merged)} domain(s) -> {blocklist_path}")

    results = {
        "dataset": str(dataset_path),
        "message_count": len(messages),
        "groups": result.groups,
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
        "sender_verdicts": {
            sender: {"group": v.group, "reason": v.reason}
            for sender, v in result.sender_verdicts.items()},
        "calls": [e.to_dict() for e in ledger.entries],
        "total_spend_usd": round(ledger.total_usd, 6),
        "trace_file": str(trace_path),
    }
    out_path.write_text(json.dumps(results, indent=2) + "\n",
                        encoding="utf-8")

    print(f"Processed {len(messages)} messages.")
    for group, ids in result.groups.items():
        print(f"  {group}: {len(ids)}")
    if result.ttl_expired:
        print(f"  Past their TTL window (stale, clearable): "
              f"{len(result.ttl_expired)}")
    if result.action_items:
        print(f"  Deadlines found in Action/Urgent mail: "
              f"{len(result.action_items)}")
    print(f"Ember calls: {len(ledger.entries)}   "
          f"Total spend: ${ledger.total_usd:.4f} (hard cap $10.00)")
    print(f"Results: {out_path}")
    print(f"Cost trace: {trace_path}")
    print("\n■ STOP — awaiting human approval. No messages were acted on.")
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Live Ember triage run (run this on the Mac).")
    parser.add_argument("--input", type=Path, default=DEFAULT_DATASET,
                        help="dataset JSON of message records "
                             f"(default: {DEFAULT_DATASET})")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT,
                        help=f"results JSON to write (default: {DEFAULT_OUT})")
    args = parser.parse_args(argv)
    if not args.input.exists():
        print(f"Dataset not found: {args.input}\n"
              f"Export the inbox to this file first (schema in README, "
              f"'Running live (Mac)').", file=sys.stderr)
        return 2
    try:
        run(args.input, args.out)
    except BudgetExceededError as e:
        print(f"\n🛑 BUDGET HARD STOP: {e}", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
