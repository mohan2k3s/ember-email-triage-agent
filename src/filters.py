"""Gmail filter plan — make an approval permanent (execution capability).

When a human approves a Bulk-clear group, the one-time backlog clear still
needs the Gmail layer. But for the senders behind that group, the approval
can be made *permanent*: a Gmail filter `from:<sender> -> Delete it` makes
Gmail itself delete all future mail from that sender — zero ongoing API
cost, no agent needed (see the build plan, "Execution capability: Gmail
filters").

This module only BUILDS the plan. It creates nothing, calls nothing, and
writes nothing unless the CLI is explicitly given --write (which writes
the plan JSON, not a live filter). Turning a plan into real Gmail filters
belongs to the execution gate in src/triage.py + src/gmail_layer.py, after
human approval.

Eligibility — deliberately narrow (guardrails from the build plan):
  * The sender must sit in the approved output's Bulk-clear group, AND
  * the verdict that put them there must come from a DETERMINISTIC rule —
    "never_opened" or "gmail_spam" (src/rules.py). Ember-judgment-only
    senders (sender-first / batched passes) get NO filter: a model's
    one-off opinion is not a permanent auto-delete rule.
  * A sender with ANY message in the Protect group is excluded entirely,
    even if other mail from them was rule-cleared. Scam mail needs eyes
    and plain-language warnings, never silent automation.

Budget: Gmail caps the number of filters per account, so the plan sorts
eligible senders by cleared-message count (worst offenders first) and
accepts a max_filters budget (default 20), reporting how many eligible
senders were cut by the budget.

Input shape: a triage/family output dict (as written to out/<id>.json by
src/family.py) with keys "groups", "rule_verdicts" and "messages"
(message id -> Message fields, including "sender").

Dry-run CLI:
    python -m src.filters --input out/mohan.json            # print only
    python -m src.filters --input out/mohan.json --write    # + plan JSON
    python -m src.filters --input out/mohan.json --max-filters 5
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

# Deterministic rule names (src/rules.py RuleVerdict.rule) whose Bulk-clear
# verdicts may become permanent filters. Nothing else qualifies.
ELIGIBLE_RULES = frozenset({"never_opened", "gmail_spam"})

GROUP_BULK_CLEAR = "Bulk-clear"
GROUP_PROTECT = "Protect"

DEFAULT_MAX_FILTERS = 20

SUMMARY_TEMPLATE = ("Auto-delete all future mail from {sender} — "
                    "you approved this sender for bulk-clear")


def _sender_address(sender: str) -> str:
    """Reduce a sender string to the bare address used in filter criteria.

    Handles 'Name <a@b.com>' and bare 'a@b.com' alike.
    """
    s = (sender or "").strip()
    if "<" in s and ">" in s:
        s = s.split("<", 1)[1].split(">", 1)[0]
    return s.strip()


def build_filter_plan(output: dict, max_filters: int = DEFAULT_MAX_FILTERS) -> dict:
    """Build the Gmail filter plan for one approved triage/family output.

    Pure function over plain dicts — no I/O, no mailbox changes. Raises
    ValueError when the output lacks the per-message sender data the plan
    is built from.
    """
    if max_filters < 0:
        raise ValueError("max_filters must be >= 0")
    groups = output.get("groups", {})
    rule_verdicts = output.get("rule_verdicts", {})
    messages = output.get("messages")
    if messages is None:
        raise ValueError(
            "output has no 'messages' map (message id -> sender): cannot "
            "build a filter plan. Use an output written by src/family.py.")

    def sender_of(message_id: str) -> str:
        try:
            return _sender_address(messages[message_id]["sender"])
        except (KeyError, TypeError) as exc:
            raise ValueError(
                f"message {message_id!r} has no sender in the output's "
                f"'messages' map") from exc

    # Protect is an absolute, sender-level veto.
    protect_senders = {sender_of(mid).lower()
                       for mid in groups.get(GROUP_PROTECT, [])}

    # Aggregate eligible Bulk-clear messages per sender.
    per_sender: dict[str, dict] = {}
    for mid in groups.get(GROUP_BULK_CLEAR, []):
        if rule_verdicts.get(mid) not in ELIGIBLE_RULES:
            continue  # Ember-judgment-only (or unruled) — never a filter
        address = sender_of(mid)
        if address.lower() in protect_senders:
            continue  # Protect veto: this sender gets eyes, not automation
        entry = per_sender.setdefault(
            address, {"sender": address, "message_count": 0, "rules": set()})
        entry["message_count"] += 1
        entry["rules"].add(rule_verdicts[mid])

    # Worst offenders first; sender name breaks ties deterministically.
    ranked = sorted(per_sender.values(),
                    key=lambda e: (-e["message_count"], e["sender"].lower()))
    kept, cut = ranked[:max_filters], ranked[max_filters:]

    specs = [{
        "sender": e["sender"],
        "message_count": e["message_count"],
        "rules": sorted(e["rules"]),
        "summary": SUMMARY_TEMPLATE.format(sender=e["sender"]),
        # users.settings.filters resource shape: criteria + action.
        # The action is addLabelIds ["TRASH"] — that is the real Gmail API
        # shape (verified against the live account's own filters,
        # Nov 25, 2026); Gmail's UI renders it as "Delete it". An earlier
        # draft used a UI-style {"deleteIt": true} field that the API does
        # not have — the setup guide the user shared caught that.
        "filter": {
            "criteria": {"from": e["sender"]},
            "action": {"addLabelIds": ["TRASH"]},
        },
    } for e in kept]

    return {
        "mailbox_id": output.get("mailbox_id"),
        "max_filters": max_filters,
        "eligible_sender_count": len(ranked),
        "planned_filter_count": len(specs),
        "cut_by_budget_count": len(cut),
        "cut_by_budget_senders": [e["sender"] for e in cut],
        "filters": specs,
    }


def render_filter_plan(plan: dict) -> str:
    """Human-readable rendering of a filter plan (the CLI's output)."""
    lines = [f"=== GMAIL FILTER PLAN (dry run — nothing will be created) ===",
             f"Mailbox: {plan.get('mailbox_id') or '(unknown)'}",
             f"Eligible senders: {plan['eligible_sender_count']}  |  "
             f"planned filters: {plan['planned_filter_count']}  |  "
             f"filter budget: {plan['max_filters']}  |  "
             f"cut by budget: {plan['cut_by_budget_count']}"]
    if plan["filters"]:
        lines.append("")
        for i, spec in enumerate(plan["filters"], 1):
            lines.append(f"{i}. {spec['summary']}")
            lines.append(f"   {spec['message_count']} cleared message(s), "
                         f"rule(s): {', '.join(spec['rules'])}")
            lines.append(f"   filter: {json.dumps(spec['filter'])}")
    if plan["cut_by_budget_senders"]:
        lines.append("")
        lines.append("Cut by the filter budget (eligible, but no filter "
                     "planned):")
        for sender in plan["cut_by_budget_senders"]:
            lines.append(f"  - {sender}")
    lines.append("")
    lines.append("■ STOP — a plan only. Creating these filters requires "
                 "human approval through the execution gate.")
    return "\n".join(lines)


# --- Dry-run CLI --------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m src.filters",
        description="Build a Gmail filter plan from an approved triage / "
                    "family output. Dry-run: prints the plan and creates "
                    "NOTHING in Gmail.")
    parser.add_argument("--input", required=True,
                        help="path to an output JSON (e.g. out/mohan.json)")
    parser.add_argument("--max-filters", type=int, default=DEFAULT_MAX_FILTERS,
                        help=f"filter budget (default {DEFAULT_MAX_FILTERS})")
    parser.add_argument("--write", action="store_true",
                        help="also write the plan to "
                             "<input-stem>.filters.json next to the input")
    args = parser.parse_args(argv)

    in_path = Path(args.input)
    output = json.loads(in_path.read_text(encoding="utf-8"))
    plan = build_filter_plan(output, max_filters=args.max_filters)
    print(render_filter_plan(plan))
    if args.write:
        out_path = in_path.with_name(in_path.stem + ".filters.json")
        out_path.write_text(json.dumps(plan, indent=2) + "\n",
                            encoding="utf-8")
        print(f"\nPlan written to {out_path} (a plan file only — "
              f"no Gmail filters were created).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
