"""Unit tests for the bisect-on-failure helpers in src/triage.py.

Born from the first live run (Nov 25, 2026): one 20-email batch chunk
failed all-or-nothing (20 messages parked in Keep) and every phishing
chunk failed (22 candidates left "Unchecked", Protect empty). The
helpers now split a failed chunk and retry down to single emails.

Run: python3 -m unittest discover tests   (from the project root)
Stdlib only, no network, $0 spent.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.ember_client import (  # noqa: E402
    EmberAPIError, PhishingVerdict, Usage, Verdict)
from src.triage import (  # noqa: E402
    ApprovalGroups, Message, _batch_chunk, _phishing_chunk)


class DummyLedger:
    def __init__(self):
        self.records = []

    def record(self, purpose, input_tokens, cached_input_tokens,
               output_tokens):
        self.records.append(purpose)


def msgs(n, prefix="m"):
    return [Message(id=f"{prefix}{i}", sender=f"s{i}@x.example",
                    subject=f"subject {i}", snippet="snippet")
            for i in range(n)]


class FlakyBatchClient:
    """Fails batch_triage for chunks bigger than `max_ok`; singles can
    also be made to fail by id."""

    def __init__(self, max_ok, fail_ids=()):
        self.max_ok = max_ok
        self.fail_ids = set(fail_ids)

    def batch_triage(self, messages):
        if len(messages) > self.max_ok or \
                any(m["id"] in self.fail_ids for m in messages):
            raise EmberAPIError("simulated failure")
        return ({m["id"]: Verdict("Bulk-clear", "junk")
                 for m in messages},
                Usage(input_tokens=10, output_tokens=10))


class FlakyPhishClient:
    def __init__(self, max_ok, fail_ids=()):
        self.max_ok = max_ok
        self.fail_ids = set(fail_ids)

    def check_phishing(self, messages):
        if len(messages) > self.max_ok or \
                any(m["id"] in self.fail_ids for m in messages):
            raise EmberAPIError("simulated failure")
        return ({m["id"]: PhishingVerdict("Dangerous", "Fake. Do not click.")
                 for m in messages},
                Usage(input_tokens=10, output_tokens=10))


class TestBatchBisect(unittest.TestCase):
    def test_bisect_recovers_whole_chunk(self):
        result = ApprovalGroups()
        ledger = DummyLedger()
        _batch_chunk(FlakyBatchClient(max_ok=5), ledger, msgs(20),
                     result, "0")
        self.assertEqual(len(result.groups["Bulk-clear"]), 20)
        self.assertEqual(result.groups["Keep"], [])

    def test_single_failure_falls_back_to_keep_with_error(self):
        result = ApprovalGroups()
        errors = []
        _batch_chunk(FlakyBatchClient(max_ok=5, fail_ids={"m7"}),
                     DummyLedger(), msgs(10), result, "0", errors)
        self.assertEqual(result.groups["Keep"], ["m7"])
        self.assertEqual(result.reasons["m7"],
                         "Ember call failed; kept for manual review.")
        self.assertEqual(errors, [("m7", "simulated failure")])


class TestPhishingBisect(unittest.TestCase):
    def test_bisect_labels_everything_and_moves_to_protect(self):
        result = ApprovalGroups()
        chunk = msgs(10)
        for m in chunk:  # phishing pass moves mail OUT of an earlier group
            result.add(m.id, Verdict("Keep", "earlier pass"))
        _phishing_chunk(FlakyPhishClient(max_ok=3), DummyLedger(),
                        chunk, result, "0")
        self.assertEqual(len(result.groups["Protect"]), 10)
        self.assertTrue(all(
            label == "Dangerous"
            for label in result.phishing_labels.values()))

    def test_single_failure_labeled_unchecked_with_error(self):
        result = ApprovalGroups()
        errors = []
        chunk = msgs(4)
        for m in chunk:
            result.add(m.id, Verdict("Keep", "earlier pass"))
        _phishing_chunk(FlakyPhishClient(max_ok=3, fail_ids={"m2"}),
                        DummyLedger(), chunk, result, "0", errors)
        self.assertEqual(result.phishing_labels["m2"], "Unchecked")
        self.assertIn("m2", result.groups["Keep"])
        self.assertEqual(errors, [("m2", "simulated failure")])


if __name__ == "__main__":
    unittest.main()
