"""Tests for the deterministic rules engine (src/rules.py).

All offline, stdlib only. The shipped config/rulebook.json is loaded for
most tests so the real configuration is validated, not a copy of it.
"""

import unittest

from src.rules import (Rulebook, apply_rules, brand_mismatch, has_link,
                       load_rulebook, matched_signals,
                       select_phishing_candidates)
from src.triage import Message


def msg(mid, sender, subject="", snippet="", date="2026-11-20",
        labels=(), opened_count=0):
    return Message(mid, sender, subject, snippet, date,
                   labels=tuple(labels), opened_count=opened_count)


class RulebookLoadingTest(unittest.TestCase):
    def test_shipped_rulebook_loads(self):
        rb = load_rulebook()
        self.assertEqual(rb.never_opened_min_messages, 5)
        self.assertEqual(rb.never_opened_window_days, 180)
        self.assertEqual(rb.spam_label, "SPAM")
        self.assertIn("credential_request", rb.phishing_signals)
        self.assertTrue(rb.brand_domain_hints)
        for label in ("Safe", "Suspicious", "Dangerous"):
            self.assertIn(label, rb.labels)


class NeverOpenedRuleTest(unittest.TestCase):
    def setUp(self):
        self.rb = load_rulebook()

    def _sender_msgs(self, n, opens=0, sender="promos@shop.example"):
        return [msg(f"x{i}", sender, f"Offer {i}", "Deals inside",
                    date=f"2026-11-{10 + i:02d}", opened_count=opens)
                for i in range(n)]

    def test_at_threshold_is_bulk_clear(self):
        outcome = apply_rules(self._sender_msgs(5), self.rb)
        self.assertEqual(len(outcome.bulk_clear), 5)
        for v in outcome.bulk_clear.values():
            self.assertEqual(v.rule, "never_opened")
            self.assertEqual(v.group, "Bulk-clear")
            self.assertIn("never opened", v.reason)

    def test_below_threshold_is_not_bulk_clear(self):
        outcome = apply_rules(self._sender_msgs(4), self.rb)
        self.assertEqual(outcome.bulk_clear, {})

    def test_one_open_saves_the_sender(self):
        msgs = self._sender_msgs(6)
        msgs[2].opened_count = 1  # user opened exactly one, once
        outcome = apply_rules(msgs, self.rb)
        self.assertEqual(outcome.bulk_clear, {})

    def test_old_mail_outside_window_does_not_count(self):
        # 5 messages, but all far older than the 180-day window relative to
        # a recent message from someone else -> in-window count is 0.
        old = [msg(f"o{i}", "promos@shop.example", "Old offer", "Deals",
                   date="2025-01-15") for i in range(5)]
        recent = msg("r1", "friend@example.com", "Hi", "Hello",
                     date="2026-11-20", opened_count=1)
        outcome = apply_rules(old + [recent], self.rb)
        self.assertEqual(outcome.bulk_clear, {})

    def test_custom_threshold_from_dict(self):
        rb = Rulebook.from_dict({"never_opened": {"min_messages": 3,
                                                  "window_days": 180}})
        outcome = apply_rules(self._sender_msgs(3), rb)
        self.assertEqual(len(outcome.bulk_clear), 3)


class SpamRuleTest(unittest.TestCase):
    def setUp(self):
        self.rb = load_rulebook()

    def test_spam_label_is_bulk_clear(self):
        m = msg("s1", "x@prize.example", "You won", "Claim now",
                labels=("SPAM",))
        outcome = apply_rules([m], self.rb)
        self.assertEqual(outcome.bulk_clear["s1"].rule, "gmail_spam")
        self.assertIn("spam", outcome.bulk_clear["s1"].reason.lower())

    def test_spam_label_case_insensitive(self):
        m = msg("s2", "x@prize.example", "You won", "Claim now",
                labels=("spam",))
        outcome = apply_rules([m], self.rb)
        self.assertIn("s2", outcome.bulk_clear)

    def test_spam_beats_never_opened(self):
        # A spam message from a never-opened sender reports the spam rule.
        msgs = [msg(f"q{i}", "junk@spammy.example", "Junk", "Junk",
                    labels=("SPAM",)) for i in range(5)]
        outcome = apply_rules(msgs, self.rb)
        for v in outcome.bulk_clear.values():
            self.assertEqual(v.rule, "gmail_spam")

    def test_unlabelled_mail_is_not_spam_cleared(self):
        m = msg("n1", "friend@example.com", "Hi", "Hello", opened_count=1)
        outcome = apply_rules([m], self.rb)
        self.assertEqual(outcome.bulk_clear, {})


class PhishingPrefilterTest(unittest.TestCase):
    def setUp(self):
        self.rb = load_rulebook()

    def test_fake_bank_email_is_selected(self):
        m = msg("ph1", "security@chase-alerts.example",
                "Chase: verify your account now",
                "Click here to verify your account and confirm your "
                "password within 24 hours: https://x.example/login")
        selected = select_phishing_candidates([m], self.rb)
        self.assertIn("ph1", selected)
        self.assertEqual(selected["ph1"].brand_mismatch, "chase")
        self.assertTrue(selected["ph1"].matched_signals)

    def test_legit_brand_domain_is_not_a_mismatch(self):
        m = msg("ok1", "alerts@chase.com", "Chase: your statement is ready",
                "Your monthly statement is ready to view")
        self.assertIsNone(brand_mismatch(m, self.rb))
        self.assertEqual(select_phishing_candidates([m], self.rb), {})

    def test_plain_personal_mail_is_not_selected(self):
        m = msg("p1", "friend@example.com", "Photos from Saturday",
                "Had a great time, here are the pictures", opened_count=2)
        self.assertEqual(select_phishing_candidates([m], self.rb), {})

    def test_link_alone_without_signals_is_not_selected(self):
        m = msg("l1", "news@paper.example", "Morning headlines",
                "Read more at https://paper.example/story", opened_count=1)
        self.assertTrue(has_link(m))  # it does have a link...
        self.assertEqual(select_phishing_candidates([m], self.rb), {})

    def test_two_signal_categories_without_link_is_selected(self):
        m = msg("t1", "support@odd.example", "Account notice",
                "We detected unusual activity. Act now to keep access.")
        phrases, categories = matched_signals(m, self.rb)
        self.assertGreaterEqual(len(categories), 2)
        self.assertIn("t1", select_phishing_candidates([m], self.rb))

    def test_single_category_without_link_is_not_selected(self):
        # The legit bank alert pattern: one credential phrase, no link.
        m = msg("b1", "alerts@bank.example", "Security alert: new sign-in",
                "Verify your identity if this was not you", opened_count=1)
        self.assertEqual(select_phishing_candidates([m], self.rb), {})

    def test_bulk_cleared_mail_is_never_a_candidate(self):
        # Spam that also looks phishy is decided by the spam rule alone.
        m = msg("z1", "security@chase-alerts.example",
                "Chase: verify your account now",
                "Click here to verify your account: https://x.example",
                labels=("SPAM",))
        outcome = apply_rules([m], self.rb)
        self.assertIn("z1", outcome.bulk_clear)
        self.assertNotIn("z1", outcome.candidates)


if __name__ == "__main__":
    unittest.main()
