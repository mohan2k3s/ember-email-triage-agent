"""TTL classification — time-bound usefulness labels (feature suite §1).

From the user's "AI Email Agent Feature Suite" (shared Nov 25, 2026):
some mail is only useful for a short window — a verification code for
minutes, a shipping update for days, a coupon for a month. This module
classifies that mail deterministically ($0, no Ember) and flags what is
ALREADY past its window at run time.

Classification only. Acting on it (auto-trash the expired) goes through
the same human-approval gate as everything else in this product —
nothing here deletes, archives, or labels anything in a real mailbox.
"""

from __future__ import annotations

from datetime import timedelta

# (label, days, subject/snippet patterns) — first match wins, shortest
# window first: a code inside a promo is still a code.
TTL_CLASSES: list[tuple[str, int, tuple[str, ...]]] = [
    ("TTL-24h", 1, (
        "verification code", "security code", "one-time code",
        "one time code", "otp", "2fa", "two-factor", "two factor",
        "password reset", "reset your password", "login link",
        "sign-in link", "signin link", "magic link",
        "code is", "your code",
    )),
    ("TTL-7d", 7, (
        "has shipped", "out for delivery", "was delivered",
        "delivery update", "shipping update", "tracking number",
        "your order is on its way", "rsvp", "calendar invite",
        "meeting invite", "invitation: ",
    )),
    ("TTL-30d", 30, (
        "coupon", "% off", "percent off", "sale ends", "deal ends",
        "offer ends", "offer expires", "promo code", "discount code",
        "black friday", "cyber monday", "limited-time", "limited time",
    )),
]


def classify_ttl(m) -> tuple[str, int] | None:
    """(label, days) for ephemeral mail, else None."""
    text = f"{m.subject} {m.snippet}".lower()
    for label, days, patterns in TTL_CLASSES:
        if any(p in text for p in patterns):
            return label, days
    return None


def ttl_report(messages, parse_date) -> tuple[dict[str, str], list[str]]:
    """({id: ttl label}, [ids already past their window]).

    The reference 'now' is the newest message date in the mailbox —
    deterministic for a dataset, and honest: 'expired' means the mail
    was already stale relative to the mailbox's own latest mail.
    `parse_date` is rules._parse_date (injected to avoid an import
    cycle through rules -> risk -> rules).
    """
    labels: dict[str, str] = {}
    expired: list[str] = []
    dated = [(m, parse_date(m.date)) for m in messages]
    known = [dt for _, dt in dated if dt is not None]
    if not known:
        return labels, expired
    reference = max(known)
    for m, dt in dated:
        hit = classify_ttl(m)
        if hit is None:
            continue
        label, days = hit
        labels[m.id] = label
        if dt is not None and dt + timedelta(days=days) < reference:
            expired.append(m.id)
    return labels, expired

