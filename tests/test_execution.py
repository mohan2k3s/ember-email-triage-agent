"""Unit tests for the wired execution gate (execute_approved, real mode).

Configured Nov 25, 2026 from the user's Gmail-filter setup guide. The
safety semantics under test, all per Bulk-clear SENDER:

  * filter-eligible (deterministic-rule) senders: the auto-delete
    filter is created (or confirmed existing) and VERIFIED before that
    sender's backlog is trashed — filter first, delete second;
  * a failed/unverified filter means NO trash for that sender;
  * a sender with any Protect message is vetoed entirely — no filter,
    no trash (a sender-level trash would delete their Protect mail);
  * Ember-judgment-only senders get no permanent filter, only the
    one-time approved backlog trash;
  * the filter payload is the real Gmail API shape from the guide:
    criteria {from} + action {addLabelIds: ["TRASH"]}.

Run: python3 -m unittest discover tests   (from the project root)
Stdlib only, no network, no mailbox touched (fake gmail layer).
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.ember_client import Verdict  # noqa: E402
from src.gmail_layer import delete_filter_payload  # noqa: E402
from src.triage import ApprovalGroups, Message, execute_approved  # noqa: E402


class FakeGmailLayer:
    """Records every call in order; configurable existing filters and
    create failures."""

    def __init__(self, existing=(), fail_create=()):
        self.calls: list[tuple[str, str]] = []
        self.existing = {a.lower() for a in existing}
        self.fail_create = {a.lower() for a in fail_create}

    def find_delete_filter(self, address):
        self.calls.append(("find", address))
        if address.lower() in self.existing:
            return {"id": "F-existing"}
        return None

    def create_delete_filter(self, address, dry_run=True):
        self.calls.append(("create", address))
        if address.lower() in self.fail_create:
            return {"dry_run": False, "verified": False, "filter_id": None}
        return {"dry_run": False, "verified": True, "filter_id": "F-new"}

    def trash_sender(self, address, dry_run=True):
        self.calls.append(("trash", address))
        return {"dry_run": False, "returncode": 0}


def build_fixture():
    """Bulk-clear: 2 rule-cleared from junk@, 1 Ember-judged from
    promo@, 1 rule-cleared from mixed@ — who ALSO has a Protect message."""
    messages = [
        Message(id="a1", sender="junk@spam.example", subject="s", snippet="x"),
        Message(id="a2", sender="junk@spam.example", subject="s", snippet="x"),
        Message(id="b1", sender="promo@ember.example", subject="s", snippet="x"),
        Message(id="c1", sender="mixed@both.example", subject="s", snippet="x"),
        Message(id="c2", sender="mixed@both.example", subject="s", snippet="x"),
    ]
    groups = ApprovalGroups()
    for mid, group in (("a1", "Bulk-clear"), ("a2", "Bulk-clear"),
                       ("b1", "Bulk-clear"), ("c1", "Bulk-clear"),
                       ("c2", "Protect")):
        groups.add(mid, Verdict(group, "test"))
    groups.rule_verdicts.update(
        {"a1": "never_opened", "a2": "never_opened", "c1": "gmail_spam"})
    return groups, messages


class TestFilterFirstOrdering(unittest.TestCase):
    def test_filter_created_before_trash_for_eligible_sender(self):
        groups, messages = build_fixture()
        fake = FakeGmailLayer()
        report = execute_approved(groups, ["Bulk-clear"], gmail_layer=fake,
                                  messages=messages)
        calls = fake.calls
        self.assertLess(calls.index(("create", "junk@spam.example")),
                        calls.index(("trash", "junk@spam.example")))
        entry = next(s for s in report["senders"]
                     if s["sender"] == "junk@spam.example")
        self.assertEqual(entry["filter"], "created")
        self.assertTrue(entry["trashed"])

    def test_failed_filter_means_no_trash(self):
        groups, messages = build_fixture()
        fake = FakeGmailLayer(fail_create={"junk@spam.example"})
        report = execute_approved(groups, ["Bulk-clear"], gmail_layer=fake,
                                  messages=messages)
        self.assertNotIn(("trash", "junk@spam.example"), fake.calls)
        entry = next(s for s in report["senders"]
                     if s["sender"] == "junk@spam.example")
        self.assertEqual(entry["filter"], "failed")
        self.assertNotIn("trashed", entry)

    def test_existing_filter_is_reused_not_recreated(self):
        groups, messages = build_fixture()
        fake = FakeGmailLayer(existing={"junk@spam.example"})
        report = execute_approved(groups, ["Bulk-clear"], gmail_layer=fake,
                                  messages=messages)
        self.assertNotIn(("create", "junk@spam.example"), fake.calls)
        self.assertIn(("trash", "junk@spam.example"), fake.calls)
        entry = next(s for s in report["senders"]
                     if s["sender"] == "junk@spam.example")
        self.assertEqual(entry["filter"], "existing")

    def test_ember_only_sender_trashed_without_filter(self):
        groups, messages = build_fixture()
        fake = FakeGmailLayer()
        report = execute_approved(groups, ["Bulk-clear"], gmail_layer=fake,
                                  messages=messages)
        self.assertIn(("trash", "promo@ember.example"), fake.calls)
        self.assertNotIn(("create", "promo@ember.example"), fake.calls)
        entry = next(s for s in report["senders"]
                     if s["sender"] == "promo@ember.example")
        self.assertEqual(entry["filter"], "not_eligible")
        self.assertTrue(entry["trashed"])

    def test_protect_sender_vetoed_entirely(self):
        groups, messages = build_fixture()
        fake = FakeGmailLayer()
        report = execute_approved(groups, ["Bulk-clear"], gmail_layer=fake,
                                  messages=messages)
        self.assertEqual(report["protect_vetoed_senders"],
                         ["mixed@both.example"])
        self.assertFalse(any(addr == "mixed@both.example"
                             for _, addr in fake.calls))


class TestPayloadShape(unittest.TestCase):
    def test_payload_matches_the_setup_guide(self):
        self.assertEqual(
            delete_filter_payload("test@example.com"),
            {"criteria": {"from": "test@example.com"},
             "action": {"addLabelIds": ["TRASH"]}})


if __name__ == "__main__":
    unittest.main()
