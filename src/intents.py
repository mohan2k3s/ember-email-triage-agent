"""Intent tags + deadline extraction (feature suite §2).

Deterministic enrichment over subject/snippet — no Ember tokens:

  * Intent tags classify mail by what it IS (receipts & bills, travel &
    bookings) or what it ASKS (needs reply), complementing the approval
    groups, which classify by what to DO with it. A message can carry
    several tags; untagged mail is simply untagged (no forced FYI).
  * Deadline extraction pulls explicit due dates out of the text
    ("due December 14", "expires Nov 30", "by Thursday") so the Action
    and Urgent groups can surface their dates. Syncing those to a
    calendar or task manager is an execution step and stays behind the
    human-approval gate like everything else here.
"""

from __future__ import annotations

import re

INTENT_PATTERNS: dict[str, tuple[str, ...]] = {
    "Receipts & Bills": (
        "invoice", "receipt", "your bill", "bill is available",
        "payment confirmation", "payment received", "payment scheduled",
        "statement is ready", "tax document", "amount due",
    ),
    "Travel & Bookings": (
        "itinerary", "flight", "boarding pass", "hotel confirmation",
        "booking confirmation", "reservation", "check-in",
        "your trip", "e-ticket", "eticket",
    ),
    "Needs Reply": (
        "please reply", "please respond", "let me know", "rsvp",
        "can you", "could you", "would you", "do you want",
        "your approval", "confirm if", "are you available",
    ),
}


def tag_intents(m) -> list[str]:
    """Intent tags for one message (possibly empty)."""
    text = f"{m.subject} {m.snippet}".lower()
    tags = [tag for tag, patterns in INTENT_PATTERNS.items()
            if any(p in text for p in patterns)]
    if "Needs Reply" not in tags and m.subject.strip().endswith("?"):
        tags.append("Needs Reply")
    return tags


_MONTHS = ("january|february|march|april|may|june|july|august|"
           "september|october|november|december|jan|feb|mar|apr|jun|"
           "jul|aug|sep|sept|oct|nov|dec")
_DEADLINE_RES = [
    re.compile(rf"\b(?:due|expires?|expiring|deadline|before|by)\s+"
               rf"(?:on\s+)?({_MONTHS})\.?\s+\d{{1,2}}(?:st|nd|rd|th)?"
               rf"(?:,?\s+\d{{4}})?", re.IGNORECASE),
    re.compile(r"\bby\s+(monday|tuesday|wednesday|thursday|friday|"
               r"saturday|sunday)\b", re.IGNORECASE),
    re.compile(rf"\b({_MONTHS})\.?\s+\d{{1,2}}(?:st|nd|rd|th)?\s+deadline\b",
               re.IGNORECASE),
]


def extract_deadline(m) -> str | None:
    """The explicit deadline phrase in a message, if any ('due Dec 14')."""
    text = f"{m.subject} {m.snippet}"
    for pattern in _DEADLINE_RES:
        hit = pattern.search(text)
        if hit:
            return hit.group(0)
    return None


def top_offenders(groups: dict, messages_by_id: dict,
                  group: str = "Bulk-clear", limit: int = 10
                  ) -> list[dict]:
    """The feature suite's 'Top Offenders' report (§4): the senders
    generating the most cleared clutter, worst first — the list a user
    acts on (filters, blocklist, or, in their other tools, unsubscribe).
    """
    from .risk import _domain_of  # sender parsing lives with risk checks
    counts: dict[str, int] = {}
    display: dict[str, str] = {}
    for mid in groups.get(group, []):
        m = messages_by_id.get(mid)
        if m is None:
            continue
        key = (m.sender or "").lower()
        counts[key] = counts.get(key, 0) + 1
        display[key] = m.sender
    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    return [{"sender": display[k], "domain": _domain_of(display[k]),
             "count": n} for k, n in ranked[:limit]]
