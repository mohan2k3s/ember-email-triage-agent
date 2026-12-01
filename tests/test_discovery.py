"""Tests for weekly discovery (src/discovery.py + the family wiring).

Discovery proposes the NEXT high-volume senders — the ones a triage run
has not already decided — for human approval. It must never classify,
group, or execute anything, and the rulebook toggle must turn it fully
off without changing any other behavior.
"""

import copy
import json
import tempfile
import unittest
from pathlib import Path

from src.discovery import (build_discovery_report, discover_top_senders,
                           normalize_sender)
from src.family import process_mailbox
from src.rules import DEFAULT_RULEBOOK_PATH, Rulebook, load_rulebook
from src.triage import Message


def _msgs(prefix, sender, n, opened=0):
    return [Message(id=f"{prefix}{i}", sender=sender,
                    subject=f"Notes {i}", snippet="Plain notes",
                    date="2026-11-20", opened_count=opened)
            for i in range(n)]


def _mixed_mailbox():
    # News 9 (none opened), Big 7 (4 unopened), Alpha/Beta 5 each
    # (tie), Small 3 (below the default min), Decided 12.
    msgs = []
    msgs += _msgs("n", "News Daily <news@daily.example>", 9, opened=0)
    big = _msgs("b", "Big Store <big@bigstore.example>", 7, opened=1)
    for m in big[:4]:
        m.opened_count = 0
    msgs += big
    msgs += _msgs("a", "Alpha <alpha@a.example>", 5, opened=1)
    msgs += _msgs("t", "Beta <beta@b.example>", 5, opened=1)
    msgs += _msgs("s", "Small <small@tiny.example>", 3, opened=0)
    msgs += _msgs("d", "Decided <gone@decided.example>", 12, opened=0)
    return msgs


class DiscoverTopSendersTest(unittest.TestCase):
    def test_ranking_counts_and_unopened(self):
        out = discover_top_senders(_mixed_mailbox(),
                                   {"gone@decided.example"})
        self.assertEqual(
            [(c["sender"], c["count"]) for c in out],
            [("News Daily <news@daily.example>", 9),
             ("Big Store <big@bigstore.example>", 7),
             ("Alpha <alpha@a.example>", 5),   # tie: sender asc
             ("Beta <beta@b.example>", 5)])
        news, big = out[0], out[1]
        self.assertEqual(news["domain"], "daily.example")
        self.assertEqual(news["unread_or_unopened"], 9)
        self.assertEqual(big["domain"], "bigstore.example")
        self.assertEqual(big["unread_or_unopened"], 4)
        for c in out:
            self.assertEqual(c["suggested_action"],
                             "Add to clearing list for approval")

    def test_decided_senders_excluded_even_unnormalized(self):
        msgs = _mixed_mailbox()
        # Without the exclusion, Decided (12) would top the list.
        out = discover_top_senders(msgs, set())
        self.assertEqual(out[0]["count"], 12)
        # The exclusion set is normalized the same way as the counting,
        # so a display-form, mixed-case entry still excludes.
        out = discover_top_senders(msgs, {"Decided <GONE@decided.example>"})
        self.assertNotIn("gone@decided.example",
                         {normalize_sender(c["sender"]) for c in out})

    def test_min_messages_filter(self):
        msgs = _mixed_mailbox()
        default = discover_top_senders(msgs, {"gone@decided.example"})
        self.assertNotIn("small@tiny.example",
                         {normalize_sender(c["sender"]) for c in default})
        lowered = discover_top_senders(msgs, {"gone@decided.example"},
                                       min_messages=3)
        self.assertIn("small@tiny.example",
                      {normalize_sender(c["sender"]) for c in lowered})

    def test_top_n_caps_the_list(self):
        out = discover_top_senders(_mixed_mailbox(),
                                   {"gone@decided.example"}, top_n=2)
        self.assertEqual([c["count"] for c in out], [9, 7])


class DiscoveryReportToggleTest(unittest.TestCase):
    def test_report_shape_and_rulebook_settings(self):
        rulebook = Rulebook.from_dict(
            {"discovery": {"enabled": True, "top_n": 1, "min_messages": 3}})
        report = build_discovery_report(
            _mixed_mailbox(), {"gone@decided.example"}, rulebook)
        self.assertTrue(report["enabled"])
        self.assertEqual(report["top_n"], 1)
        self.assertEqual(len(report["candidates"]), 1)
        self.assertEqual(report["candidates"][0]["count"], 9)

    def test_defaults_on_when_section_missing(self):
        rulebook = Rulebook.from_dict({})
        self.assertTrue(rulebook.discovery_enabled)
        self.assertEqual(rulebook.discovery_top_n, 10)
        self.assertEqual(rulebook.discovery_min_messages, 5)

    def test_toggle_off_returns_none(self):
        rulebook = Rulebook.from_dict({"discovery": {"enabled": False}})
        self.assertFalse(rulebook.discovery_enabled)
        self.assertIsNone(build_discovery_report(
            _mixed_mailbox(), set(), rulebook))


def _inline_entry():
    # A 6-message sender the mock client files under Keep (neutral text,
    # opened at least once so the never-opened rule cannot clear it) —
    # undecided, so discovery should propose it. Plus a 5-message
    # never-opened sender the rules bulk-clear — decided, so discovery
    # must NOT propose it.
    messages = [{"id": f"k{i}", "sender": "Hobby Club <club@hobby.example>",
                 "subject": f"Club notes {i}", "snippet": "Notes from the club",
                 "date": f"2026-11-{10 + i:02d}", "labels": [],
                 "opened_count": 1} for i in range(6)]
    messages += [{"id": f"p{i}", "sender": "Promos <promos@shop.example>",
                  "subject": f"Store news {i}",
                  "snippet": "Updates from the store",
                  "date": f"2026-11-{10 + i:02d}", "labels": [],
                  "opened_count": 0} for i in range(5)]
    return {"id": "disc", "owner": "Disc", "source": "inline",
            "messages": messages}


def _rulebook_with_discovery(enabled: bool) -> Rulebook:
    data = json.loads(Path(DEFAULT_RULEBOOK_PATH).read_text(encoding="utf-8"))
    data = copy.deepcopy(data)
    data.setdefault("discovery", {})["enabled"] = enabled
    return Rulebook.from_dict(data)


class FamilyDiscoveryTest(unittest.TestCase):
    def test_family_output_proposes_undecided_sender(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = process_mailbox(_inline_entry(), load_rulebook(),
                                  Path(tmp))
            discovery = out["discovery"]
            self.assertIsNotNone(discovery)
            self.assertTrue(discovery["enabled"])
            by_sender = {normalize_sender(c["sender"]): c
                         for c in discovery["candidates"]}
            self.assertIn("club@hobby.example", by_sender)
            self.assertEqual(by_sender["club@hobby.example"]["count"], 6)
            # The rule-cleared sender is decided — never proposed.
            self.assertNotIn("promos@shop.example", by_sender)
            self.assertEqual(len(out["groups"]["Bulk-clear"]), 5)

    def test_family_output_discovery_none_when_disabled(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = process_mailbox(_inline_entry(),
                                  _rulebook_with_discovery(False),
                                  Path(tmp))
            self.assertIsNone(out["discovery"])

    def test_discovery_never_mutates_groups(self):
        entry = _inline_entry()
        with tempfile.TemporaryDirectory() as tmp:
            on = process_mailbox(entry, _rulebook_with_discovery(True),
                                 Path(tmp))
            off = process_mailbox(entry, _rulebook_with_discovery(False),
                                  Path(tmp))
            self.assertEqual(on["groups"], off["groups"])
            self.assertEqual(on["reasons"], off["reasons"])
            self.assertEqual(on["rule_verdicts"], off["rule_verdicts"])


if __name__ == "__main__":
    unittest.main()
