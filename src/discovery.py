"""Weekly discovery — find the NEXT high-volume senders.

The cleanup must keep improving instead of sitting idle on the same
decided set: after a triage run has passed judgment on the senders it
knows, this module ranks the senders it has NOT decided yet by message
volume and proposes the top ones as candidates for the clearing list.

Deterministic and $0: pure counting over message records. No Ember
calls, no network, no randomness.

PROPOSALS ONLY — discovery never classifies a message, never adds a
sender to any group, and never executes anything. Every candidate goes
to the human, who approves (or not) before that sender can join a
clearing list in a later run. The Protect veto is untouched by design:
senders the run already decided — rule verdicts, Bulk-clear, Protect —
are excluded by the caller through `decided_senders`, so a Protect
sender can never surface here as a clearing candidate.

The on/off toggle lives in the shared rulebook ("discovery" section,
see src/rules.py): a user who does not want weekly discovery sets
"enabled": false and every mailbox output simply carries
"discovery": None.
"""

from __future__ import annotations

from .filters import _sender_address
from .risk import _domain_of

SUGGESTED_ACTION = "Add to clearing list for approval"


def normalize_sender(sender: str) -> str:
    """Reduce a sender string to the normalized address used for
    counting and for the decided-sender exclusion set: the bare address
    from filters._sender_address, lowercased (the same normalization
    risk._address applies)."""
    return _sender_address(sender).lower()


def discover_top_senders(messages, decided_senders,
                         top_n: int = 10, min_messages: int = 5
                         ) -> list[dict]:
    """Rank not-yet-decided senders by volume in one mailbox's messages.

    `decided_senders` is a set of normalized addresses (see
    normalize_sender) that already received a verdict in this run; any
    sender in it is excluded, however much mail they sent. Senders below
    `min_messages` messages are excluded too. Ranking is count
    descending, sender ascending on ties (the top_offenders style in
    src/intents.py). Returns up to `top_n` proposal dicts.
    """
    decided = {normalize_sender(s) for s in decided_senders}
    counts: dict[str, int] = {}
    unopened: dict[str, int] = {}
    display: dict[str, str] = {}
    for m in messages:
        key = normalize_sender(m.sender)
        if key in decided:
            continue
        counts[key] = counts.get(key, 0) + 1
        if (m.opened_count or 0) == 0:
            unopened[key] = unopened.get(key, 0) + 1
        display[key] = m.sender
    ranked = sorted(
        ((key, n) for key, n in counts.items() if n >= min_messages),
        key=lambda kv: (-kv[1], kv[0]))
    return [{
        "sender": display[key],
        "domain": _domain_of(display[key]),
        "count": n,
        "unread_or_unopened": unopened.get(key, 0),
        "suggested_action": SUGGESTED_ACTION,
    } for key, n in ranked[:top_n]]


def build_discovery_report(messages, decided_senders, rulebook):
    """The per-mailbox discovery block for a family output dict.

    Returns None when the rulebook's discovery toggle is off — the
    caller stores that None verbatim, so a disabled run's output is
    unchanged apart from the key itself. When on, returns
    {"enabled": True, "top_n": ..., "candidates": [...]} built from the
    rulebook's own top_n / min_messages settings.
    """
    if not rulebook.discovery_enabled:
        return None
    return {
        "enabled": True,
        "top_n": rulebook.discovery_top_n,
        "candidates": discover_top_senders(
            messages, decided_senders,
            top_n=rulebook.discovery_top_n,
            min_messages=rulebook.discovery_min_messages),
    }
