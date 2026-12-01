"""Tests for the family runner (src/family.py).

Proves the family-scale claim: ONE rulebook object, loaded once, drives
every mailbox — and each mailbox's output stays strictly separate.
"""

import json
import tempfile
import unittest
from pathlib import Path

from src.family import process_mailbox, run_family
from src.rules import Rulebook, load_rulebook


def _never_opened_set(prefix, sender, n=4):
    # Subject/snippet deliberately avoid the mock client's bulk keywords,
    # so ONLY the never-opened rule can bulk-clear these — that is what
    # isolates the rulebook's effect in the tests below.
    return [{"id": f"{prefix}{i}", "sender": sender,
             "subject": f"Store news {i}", "snippet": "Updates from the store",
             "date": f"2026-11-{10 + i:02d}", "labels": [],
             "opened_count": 0} for i in range(n)]


class FamilyRunTest(unittest.TestCase):
    def test_mock_family_run_writes_separate_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            outputs = run_family(out_dir=tmp)
            self.assertEqual(set(outputs), {"mohan", "wife"})
            for mailbox_id in ("mohan", "wife"):
                path = Path(tmp) / f"{mailbox_id}.json"
                self.assertTrue(path.exists())
                on_disk = json.loads(path.read_text(encoding="utf-8"))
                self.assertEqual(on_disk["mailbox_id"], mailbox_id)

    def test_no_cross_mailbox_leakage(self):
        with tempfile.TemporaryDirectory() as tmp:
            outputs = run_family(out_dir=tmp)
            mohan_ids = {mid for ids in outputs["mohan"]["groups"].values()
                         for mid in ids}
            wife_ids = {mid for ids in outputs["wife"]["groups"].values()
                        for mid in ids}
            self.assertTrue(mohan_ids)
            self.assertTrue(wife_ids)
            self.assertEqual(mohan_ids & wife_ids, set())
            # Every message lands in exactly one group per mailbox.
            self.assertEqual(len(mohan_ids), outputs["mohan"]["message_count"])
            self.assertEqual(len(wife_ids), outputs["wife"]["message_count"])

    def test_mock_mailboxes_hit_expected_groups(self):
        with tempfile.TemporaryDirectory() as tmp:
            outputs = run_family(out_dir=tmp)
            mohan = outputs["mohan"]["groups"]
            self.assertEqual(set(mohan["Protect"]), {"ph1", "ph2"})
            self.assertIn("p1", mohan["Bulk-clear"])   # never-opened rule
            self.assertIn("s1", mohan["Bulk-clear"])   # confirmed spam
            wife = outputs["wife"]["groups"]
            self.assertEqual(set(wife["Protect"]), {"w-ph1"})
            self.assertIn("w-n1", wife["Bulk-clear"])  # never-opened, at threshold
            self.assertIn("w-s1", wife["Bulk-clear"])  # confirmed spam

    def test_same_rulebook_object_drives_both_mailboxes(self):
        # Two synthetic mailboxes, each with a 4-message never-opened
        # sender. The shipped rulebook (min 5) clears NEITHER; a shared
        # custom rulebook (min 3) clears BOTH — proving the identical
        # rulebook object, not per-mailbox rules, drove both runs.
        mailboxes = [
            {"id": "a", "owner": "A", "source": "inline",
             "messages": _never_opened_set("a", "promos@a.example")},
            {"id": "b", "owner": "B", "source": "inline",
             "messages": _never_opened_set("b", "promos@b.example")},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            default_out = run_family(rulebook=load_rulebook(),
                                     mailboxes=mailboxes, out_dir=tmp)
            for out in default_out.values():
                self.assertEqual(out["groups"]["Bulk-clear"], [])

            custom = Rulebook.from_dict(
                {"never_opened": {"min_messages": 3, "window_days": 180}})
            custom_out = run_family(rulebook=custom,
                                    mailboxes=mailboxes, out_dir=tmp)
            for out in custom_out.values():
                self.assertEqual(len(out["groups"]["Bulk-clear"]), 4)
                for mid in out["groups"]["Bulk-clear"]:
                    self.assertEqual(out["rule_verdicts"][mid], "never_opened")

    def test_process_mailbox_uses_passed_rulebook(self):
        entry = {"id": "solo", "owner": "Solo", "source": "inline",
                 "messages": _never_opened_set("s", "promos@s.example", n=5)}
        with tempfile.TemporaryDirectory() as tmp:
            out = process_mailbox(entry, load_rulebook(), Path(tmp))
            self.assertEqual(len(out["groups"]["Bulk-clear"]), 5)
            self.assertEqual(out["rulebook_version"], load_rulebook().version)


if __name__ == "__main__":
    unittest.main()
