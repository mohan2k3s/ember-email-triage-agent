"""Repair pass for a completed live run — run on the user's Mac.

    python3 src/finish_run.py

Why this exists: the first full live run (Nov 25, 2026) COMPLETED and
wrote results.json, but two all-or-nothing failure modes left leftovers:

  * one 20-email batch chunk failed outright -> its 20 messages were
    parked in Keep with the reason "Ember call failed; kept for manual
    review."
  * every phishing chunk failed -> all 22 pre-filtered candidates were
    labeled "Unchecked" and Protect stayed empty.

Re-running the whole pipeline for that costs another ~4 minutes and
repeats 80+ good calls. This script instead re-runs ONLY the leftovers,
using the bisect-on-failure helpers in src/triage.py (a failed chunk is
split and retried down to single emails), merges the new verdicts into
the existing results.json, and extends the SAME cost trace. Any email
that still fails is reported WITH its actual error message — the first
run's fallbacks swallowed those, which is why this script exists.

Nothing is executed against any mailbox; the merged results still stop
at human approval, exactly like the main run.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from pathlib import Path

# Allow running both as `python3 -m src.finish_run` and
# `python3 src/finish_run.py`.
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from src.cost_counter import BudgetExceededError, CostLedger
    from src.ember_client import RealEmberClient
    from src.run_mac import DEFAULT_DATASET, DEFAULT_OUT, load_dataset
    from src.triage import ApprovalGroups, _batch_chunk, _phishing_chunk
else:
    from .cost_counter import BudgetExceededError, CostLedger
    from .ember_client import RealEmberClient
    from .run_mac import DEFAULT_DATASET, DEFAULT_OUT, load_dataset
    from .triage import ApprovalGroups, _batch_chunk, _phishing_chunk

FALLBACK_REASON = "Ember call failed; kept for manual review."
BATCH_REPAIR_SIZE = 20
PHISH_REPAIR_SIZE = 10


def finish(dataset_path: Path, out_path: Path) -> dict:
    api_key = os.environ.get("MODEL_API_KEY")
    if not api_key:
        api_key = getpass.getpass(
            "Meta Model API key (hidden, not stored): ").strip()
    if not api_key:
        raise SystemExit("No API key provided — aborting before any call.")

    results = json.loads(out_path.read_text(encoding="utf-8"))
    by_id = {m.id: m for m in load_dataset(dataset_path)}

    batch_ids = [mid for mid, why in results["reasons"].items()
                 if why == FALLBACK_REASON]
    phish_ids = [mid for mid, label in results["phishing_labels"].items()
                 if label == "Unchecked"]
    print(f"Leftovers: {len(batch_ids)} unclassified, "
          f"{len(phish_ids)} phishing-unchecked.")
    if not batch_ids and not phish_ids:
        print("Nothing to repair — results are complete.")
        return results

    # Rebuild the groups object so the helpers can add/move against the
    # full picture, then write the merged state back at the end.
    scratch = ApprovalGroups(
        groups={g: list(ids) for g, ids in results["groups"].items()},
        reasons=dict(results["reasons"]),
        phishing_labels=dict(results["phishing_labels"]),
        rule_verdicts=dict(results.get("rule_verdicts", {})),
    )
    # Batch leftovers come OUT of Keep first; the helper re-adds each one
    # with its real verdict (or the fallback again if it still fails).
    for mid in batch_ids:
        for ids in scratch.groups.values():
            if mid in ids:
                ids.remove(mid)
                break
        scratch.reasons.pop(mid, None)

    trace_path = out_path.with_suffix(".trace.jsonl")
    ledger = CostLedger(trace_path)  # continues the run's own trace
    client = RealEmberClient(api_key=api_key)
    errors: list[tuple[str, str]] = []

    batch_msgs = [by_id[mid] for mid in batch_ids if mid in by_id]
    for i in range(0, len(batch_msgs), BATCH_REPAIR_SIZE):
        _batch_chunk(client, ledger, batch_msgs[i:i + BATCH_REPAIR_SIZE],
                     scratch, f"repair{i // BATCH_REPAIR_SIZE}", errors)

    phish_msgs = [by_id[mid] for mid in phish_ids if mid in by_id]
    for i in range(0, len(phish_msgs), PHISH_REPAIR_SIZE):
        _phishing_chunk(client, ledger,
                        phish_msgs[i:i + PHISH_REPAIR_SIZE],
                        scratch, f"repair{i // PHISH_REPAIR_SIZE}", errors)

    results["groups"] = scratch.groups
    results["reasons"] = scratch.reasons
    results["phishing_labels"] = scratch.phishing_labels
    results["calls"] = [e.to_dict() for e in ledger.entries]
    results["total_spend_usd"] = round(ledger.total_usd, 6)
    out_path.write_text(json.dumps(results, indent=2) + "\n",
                        encoding="utf-8")

    still_batch = sum(1 for mid in batch_ids
                      if scratch.reasons.get(mid) == FALLBACK_REASON)
    still_phish = sum(1 for mid in phish_ids
                      if scratch.phishing_labels.get(mid) == "Unchecked")
    print(f"Repaired: {len(batch_ids) - still_batch} classified, "
          f"{len(phish_ids) - still_phish} phishing-checked.")
    for group, ids in scratch.groups.items():
        print(f"  {group}: {len(ids)}")
    print(f"Ember calls (cumulative): {len(ledger.entries)}   "
          f"Total spend: ${ledger.total_usd:.4f} (hard cap $10.00)")
    print(f"Results updated: {out_path}")
    if errors:
        print("\nStill failing — actual errors:")
        for mid, err in errors:
            print(f"  - {mid}: {err}")
    print("\n■ STOP — awaiting human approval. No messages were acted on.")
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Repair the leftovers of a live Ember triage run.")
    parser.add_argument("--input", type=Path, default=DEFAULT_DATASET,
                        help=f"dataset JSON (default: {DEFAULT_DATASET})")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT,
                        help=f"results JSON to repair in place "
                             f"(default: {DEFAULT_OUT})")
    args = parser.parse_args(argv)
    if not args.out.exists():
        print(f"Results not found: {args.out}\n"
              f"Run src/run_mac.py first.", file=sys.stderr)
        return 2
    try:
        finish(args.input, args.out)
    except BudgetExceededError as e:
        print(f"\n🛑 BUDGET HARD STOP: {e}", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
