"""Unit tests for the enrichment layer (feature suite, Nov 25, 2026):
TTL classification + expiry (src/ttl.py), intent tags + deadline
extraction (src/intents.py), and the Top Offenders report.

Run: python3 -m unittest discover tests   (from the project root)
Stdlib only, no network, $0 spent.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.intents import extract_deadline, tag_intents, top_offenders  # noqa: E402
from src.rules import _parse_date  # noqa: E402
from src.triage import Message, run_triage  # noqa: E402
from src.ttl import classify_ttl, ttl_report  # noqa: E402


class TestTTL(unittest.TestCase):
    def test_verification_code_is_24h(self):
        m = Message(id="1", sender="a@b.example",
                    subject="Your verification code",
                    snippet="Your code is 123456.")
        self.assertEqual(classify_ttl(m), ("TTL-24h", 1))

    def test_shipping_is_7d_and_coupon_is_30d(self):
        ship = Message(id="2", sender="a@b.example", subject="Order update",
                       snippet="Your package has shipped.")
        self.assertEqual(classify_ttl(ship), ("TTL-7d", 7))
        promo = Message(id="3", sender="a@b.example", subject="Sale",
                        snippet="Use this coupon for 20% off.")
        self.assertEqual(classify_ttl(promo), ("TTL-30d", 30))

    def test_plain_mail_has_no_ttl(self):
        m = Message(id="4", sender="a@b.example", subject="Hello",
                    snippet="How are you?")
        self.assertIsNone(classify_ttl(m))

    def test_expired_relative_to_newest_mail(self):
        old = Message(id="5", sender="a@b.example",
                      subject="Your verification code", snippet="Code: 1.",
                      date="2026-11-01T10:00:00Z")
        fresh = Message(id="6", sender="a@b.example", subject="Hello",
                        snippet="Hi.", date="2026-11-20T10:00:00Z")
        labels, expired = ttl_report([old, fresh], _parse_date)
        self.assertEqual(labels, {"5": "TTL-24h"})
        self.assertEqual(expired, ["5"])


class TestIntents(unittest.TestCase):
    def test_receipts_and_travel_tags(self):
        bill = Message(id="7", sender="a@b.example", subject="Your bill",
                       snippet="Your bill is available. Amount due: $55.")
        self.assertIn("Receipts & Bills", tag_intents(bill))
        trip = Message(id="8", sender="a@b.example",
                       subject="Your itinerary",
                       snippet="Your flight departs Friday.")
        self.assertIn("Travel & Bookings", tag_intents(trip))

    def test_needs_reply_from_question_subject(self):
        m = Message(id="9", sender="a@b.example",
                    subject="Are you available Thursday?", snippet="Thanks.")
        self.assertIn("Needs Reply", tag_intents(m))

    def test_deadline_extraction(self):
        m = Message(id="10", sender="a@b.example", subject="Bill",
                    snippet="Your bill of $55.27 is due December 14.")
        self.assertEqual(extract_deadline(m), "due December 14")
        m2 = Message(id="11", sender="a@b.example", subject="Deck",
                     snippet="Can you send the deck by Thursday?")
        self.assertEqual(extract_deadline(m2), "by Thursday")
        m3 = Message(id="12", sender="a@b.example", subject="Hi",
                     snippet="No dates here.")
        self.assertIsNone(extract_deadline(m3))


class TestTopOffendersAndPipeline(unittest.TestCase):
    def test_top_offenders_counts(self):
        groups = {"Bulk-clear": ["1", "2", "3"]}
        by_id = {
            "1": Message(id="1", sender="spam@junk.example",
                         subject="", snippet=""),
            "2": Message(id="2", sender="spam@junk.example",
                         subject="", snippet=""),
            "3": Message(id="3", sender="ads@promo.example",
                         subject="", snippet=""),
        }
        top = top_offenders(groups, by_id)
        self.assertEqual(top[0]["sender"], "spam@junk.example")
        self.assertEqual(top[0]["count"], 2)
        self.assertEqual(top[0]["domain"], "junk.example")

    def test_run_triage_populates_enrichment(self):
        msgs = [Message(id="20", sender="bank@bank.example",
                        subject="Your bill is available",
                        snippet="Amount due: $10, due December 14.",
                        date="2026-11-20T10:00:00Z"),
                Message(id="21", sender="a@b.example",
                        subject="Your verification code",
                        snippet="Your code is 999999.",
                        date="2026-11-01T10:00:00Z")]
        result = run_triage(msgs)
        self.assertEqual(result.ttl_labels.get("21"), "TTL-24h")
        self.assertIn("21", result.ttl_expired)
        self.assertIn("Receipts & Bills",
                      result.intents.get("20", []))


if __name__ == "__main__":
    unittest.main()
