"""Deterministic rules engine — the smart layer's $0 pass.

No Ember calls, no network, no randomness. Given message records and the
shared rulebook (config/rulebook.json), this module decides, per message:

  (a) Gmail SPAM label            -> Bulk-clear (confirmed spam).
  (b) Sender never-opened rule    -> Bulk-clear candidate. A sender qualifies
      when, looking at the last `window_days` of mail, they sent at least
      `min_messages` messages and the user opened NONE of them. Nobody
      misses what they never read.
  (c) Phishing pre-filter         -> the suspicious subset that (and only
      that) is worth spending Ember tokens on: messages with a link plus a
      credential / urgency / payment signal, signals from 2+ categories, or
      a brand/domain mismatch (says "Chase", sends from somewhere else).

Everything else passes through untouched to the sender-first / batched
Ember passes. Messages decided here never reach Ember — that is the cost
story: rules 1–2 shrink the inbox for free, Ember reads only the risky
remainder.

The rulebook is mailbox-independent by design: load it once, apply the same
object to every family mailbox (see src/family.py).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .risk import CANDIDATE_THRESHOLD, score_message, sender_history

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RULEBOOK_PATH = PROJECT_ROOT / "config" / "rulebook.json"

GROUP_BULK_CLEAR = "Bulk-clear"


# --- Rulebook ---------------------------------------------------------------

@dataclass
class Rulebook:
    """The one shared rulebook. Same object, every mailbox."""
    never_opened_min_messages: int = 5
    never_opened_window_days: int = 180
    never_opened_reason_template: str = (
        "You have never opened any email from {sender} "
        "({count} emails in the last {window_days} days).")
    spam_label: str = "SPAM"
    spam_reason_template: str = "Gmail marked this email as spam."
    phishing_signals: dict[str, list[str]] = field(default_factory=dict)
    brand_domain_hints: list[dict] = field(default_factory=list)
    labels: dict[str, dict] = field(default_factory=dict)
    # Weekly discovery (src/discovery.py): propose the next high-volume
    # senders not yet decided, for human approval. On by default; the
    # rulebook's "discovery" section turns it off per the user's choice.
    discovery_enabled: bool = True
    discovery_top_n: int = 10
    discovery_min_messages: int = 5
    version: int = 1

    @classmethod
    def from_dict(cls, d: dict) -> "Rulebook":
        never = d.get("never_opened", {})
        spam = d.get("spam", {})
        discovery = d.get("discovery", {})
        return cls(
            never_opened_min_messages=int(never.get("min_messages", 5)),
            never_opened_window_days=int(never.get("window_days", 180)),
            never_opened_reason_template=never.get(
                "reason_template", cls.never_opened_reason_template),
            spam_label=str(spam.get("gmail_label", "SPAM")),
            spam_reason_template=spam.get(
                "reason_template", cls.spam_reason_template),
            phishing_signals={k: [s.lower() for s in v]
                              for k, v in d.get("phishing_signals", {}).items()},
            brand_domain_hints=d.get("brand_domain_hints", []),
            labels=d.get("labels", {}),
            discovery_enabled=bool(discovery.get("enabled", True)),
            discovery_top_n=int(discovery.get("top_n", 10)),
            discovery_min_messages=int(discovery.get("min_messages", 5)),
            version=int(d.get("version", 1)),
        )

    def label_template(self, label: str) -> str:
        return self.labels.get(label, {}).get("reason_template", "")


def load_rulebook(path: str | Path | None = None) -> Rulebook:
    """Load the shared rulebook from JSON (default: config/rulebook.json)."""
    p = Path(path) if path else DEFAULT_RULEBOOK_PATH
    return Rulebook.from_dict(json.loads(p.read_text(encoding="utf-8")))


# --- Verdicts ---------------------------------------------------------------

@dataclass
class RuleVerdict:
    """A deterministic decision about one message."""
    message_id: str
    rule: str            # "gmail_spam" | "never_opened"
    group: str           # always Bulk-clear for rule verdicts
    reason: str


@dataclass
class PhishingCandidate:
    """A message the cheap pre-filter selected for the Ember phishing pass."""
    message_id: str
    matched_signals: list[str] = field(default_factory=list)
    categories: list[str] = field(default_factory=list)
    brand_mismatch: str | None = None  # brand name when a mismatch was found
    risk_score: int = 0                # weighted score from src/risk.py
    risk_signals: list[str] = field(default_factory=list)  # signal names
    risk_detail: str = ""              # one-line signal summary for Ember


@dataclass
class RuleOutcome:
    bulk_clear: dict[str, RuleVerdict] = field(default_factory=dict)
    candidates: dict[str, PhishingCandidate] = field(default_factory=dict)


# --- Helpers ----------------------------------------------------------------

def _parse_date(value: str) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _sender_domain(sender: str) -> str:
    """Extract the domain from 'Name <a@b.com>' or a bare address."""
    s = sender.lower()
    if "@" not in s:
        return s.strip()
    domain = s.rsplit("@", 1)[1]
    return domain.split(">")[0].strip().strip(".")


def _text_of(m) -> str:
    return f"{m.sender} {m.subject} {m.snippet}".lower()


_LINK_MARKERS = ("http://", "https://", "www.")


def has_link(m) -> bool:
    text = _text_of(m)
    return any(marker in text for marker in _LINK_MARKERS)


def matched_signals(m, rulebook: Rulebook) -> tuple[list[str], list[str]]:
    """Return (matched phrases, matched categories) for one message."""
    text = _text_of(m)
    phrases: list[str] = []
    categories: list[str] = []
    for category, signals in rulebook.phishing_signals.items():
        hits = [s for s in signals if s in text]
        if hits:
            categories.append(category)
            phrases.extend(hits)
    return phrases, categories


def brand_in_text(text: str, brand: str) -> bool:
    """Word-boundary brand match. Substring matching is unsafe for short
    brand names — 'irs' hides inside 'first', 'ups' inside 'groups' —
    which would flag half the inbox once those brands were added to the
    rulebook (Nov 25, 2026, from the phishing-technique research)."""
    return re.search(rf"\b{re.escape(brand)}\b", text) is not None


def brand_mismatch(m, rulebook: Rulebook) -> str | None:
    """Return the brand name if the message invokes a known brand but the
    sender's domain is not one of that brand's legitimate domains."""
    text = _text_of(m)
    domain = _sender_domain(m.sender)
    for hint in rulebook.brand_domain_hints:
        brand = hint.get("brand", "").lower()
        if not brand:
            continue
        if brand_in_text(text, brand) \
                and domain not in hint.get("legit_domains", []):
            return hint["brand"]
    return None


# --- The engine ---------------------------------------------------------------

def _never_opened_senders(messages, rulebook: Rulebook) -> dict[str, int]:
    """Map of sender -> in-window message count for senders the user has
    NEVER opened and who sent >= min_messages inside the window."""
    parsed = [(m, _parse_date(m.date)) for m in messages]
    dated = [dt for _, dt in parsed if dt is not None]
    reference = max(dated) if dated else datetime.now(timezone.utc)

    by_sender: dict[str, list] = {}
    for m, dt in parsed:
        by_sender.setdefault(m.sender.lower(), []).append((m, dt))

    qualifying: dict[str, int] = {}
    for sender, items in by_sender.items():
        in_window = [(m, dt) for m, dt in items
                     if dt is None
                     or (reference - dt).days <= rulebook.never_opened_window_days]
        if len(in_window) < rulebook.never_opened_min_messages:
            continue
        if sum(m.opened_count for m, _ in in_window) > 0:
            continue  # the user opened at least one — not never-opened
        qualifying[sender] = len(in_window)
    return qualifying


def select_phishing_candidates(messages, rulebook: Rulebook,
                               blocklist=None, learning=None
                               ) -> dict[str, PhishingCandidate]:
    """Cheap pre-filter: pick the suspicious subset for the Ember pass.

    A message is selected when ANY of these holds:
      * brand/domain mismatch (pretends to be a known brand, wrong domain);
      * it contains a link AND at least one phishing signal phrase;
      * its signal phrases span 2+ signal categories (even without a link);
      * its weighted risk score (src/risk.py — the detection spec's
        checks: typosquatting, homoglyph domains, display-name spoofing,
        obfuscated links, first-time-sender anomalies, blocklist hits,
        and the header/attachment checks when the data exists) reaches
        the candidate threshold.
    """
    history = sender_history(messages)
    selected: dict[str, PhishingCandidate] = {}
    for m in messages:
        phrases, categories = matched_signals(m, rulebook)
        mismatch = brand_mismatch(m, rulebook)
        assessment = score_message(
            m, rulebook, history=history, blocklist=blocklist,
            weight_mult=(learning or {}).get("weight_multipliers"),
            learned_phrases=(learning or {}).get("learned_phrases"))
        if mismatch or (has_link(m) and phrases) or len(categories) >= 2 \
                or assessment.score >= CANDIDATE_THRESHOLD:
            selected[m.id] = PhishingCandidate(
                message_id=m.id, matched_signals=phrases,
                categories=categories, brand_mismatch=mismatch,
                risk_score=assessment.score,
                risk_signals=[s.name for s in assessment.signals],
                risk_detail=assessment.describe())
    return selected


def apply_rules(messages, rulebook: Rulebook, blocklist=None,
                learning=None) -> RuleOutcome:
    """Apply the deterministic rules to one mailbox's messages.

    Order: confirmed spam first (most definitive), then never-opened, then
    the phishing pre-filter over what remains. A message gets at most one
    rule verdict, and bulk-cleared messages are never phishing candidates.
    """
    outcome = RuleOutcome()
    never_opened = _never_opened_senders(messages, rulebook)
    spam_label = rulebook.spam_label.upper()

    for m in messages:
        labels = {str(lbl).upper() for lbl in m.labels}
        if spam_label in labels:
            outcome.bulk_clear[m.id] = RuleVerdict(
                message_id=m.id, rule="gmail_spam", group=GROUP_BULK_CLEAR,
                reason=rulebook.spam_reason_template)
            continue
        count = never_opened.get(m.sender.lower())
        if count is not None:
            outcome.bulk_clear[m.id] = RuleVerdict(
                message_id=m.id, rule="never_opened", group=GROUP_BULK_CLEAR,
                reason=rulebook.never_opened_reason_template.format(
                    sender=m.sender, count=count,
                    window_days=rulebook.never_opened_window_days))

    remainder = [m for m in messages if m.id not in outcome.bulk_clear]
    outcome.candidates = select_phishing_candidates(
        remainder, rulebook, blocklist=blocklist, learning=learning)
    return outcome
