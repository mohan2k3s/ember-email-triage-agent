"""Unit tests for the weighted risk-scoring layer (src/risk.py) and its
pre-filter integration — the checks added from the user's phishing &
spam detection specification (Nov 25, 2026).

Covered here: display-name spoofing, typosquatting, homoglyph/punycode
domains, obfuscated links (shortener / raw IP), credential-harvest path
signatures, the Layer-4 category weights, the dormant header/attachment
checks firing when their data IS present, blocklist scoring, and
score-based candidacy in apply_rules. The spec's auto-trash tier is
deliberately NOT adopted — Protect stays a human decision.

Run: python3 -m unittest discover tests   (from the project root)
Stdlib only, no network, $0 spent.
"""

import sys
import unittest
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.risk import (  # noqa: E402
    CANDIDATE_THRESHOLD, extract_iocs, levenshtein, score_message,
    sender_history)
from src.rules import apply_rules, load_rulebook  # noqa: E402
from src.triage import Message  # noqa: E402

RULEBOOK = load_rulebook()


@dataclass
class RichMessage:
    """Message with the optional fields the current export lacks —
    proves the header/attachment checks fire when data is present."""
    sender: str
    subject: str = ""
    snippet: str = ""
    opened_count: int = 0
    auth_results: str | None = None
    reply_to: str | None = None
    attachments: list | None = None
    links: list | None = None


def names(assessment):
    return {s.name for s in assessment.signals}


class TestIdentityChecks(unittest.TestCase):
    def test_legit_brand_mail_scores_low(self):
        m = Message(id="1", sender="PayPal <service@paypal.com>",
                    subject="Your receipt", snippet="Thanks for your payment.")
        a = score_message(m, RULEBOOK)
        self.assertNotIn("display_name_spoof", names(a))
        self.assertNotIn("typosquat", names(a))
        self.assertLess(a.score, CANDIDATE_THRESHOLD)

    def test_display_name_spoof_fires(self):
        m = Message(id="2", sender="PayPal Support <help@randomhost.net>",
                    subject="Account notice", snippet="Hello.")
        a = score_message(m, RULEBOOK)
        self.assertIn("display_name_spoof", names(a))

    def test_typosquat_fires(self):
        m = Message(id="3", sender="alerts@amazom.com",
                    subject="Delivery update", snippet="Your package.")
        self.assertIn("typosquat", names(score_message(m, RULEBOOK)))
        self.assertEqual(levenshtein("amazom.com", "amazon.com"), 1)

    def test_punycode_fires(self):
        m = Message(id="4", sender="security@xn--ppal-43d.com",
                    subject="Notice", snippet="Hello.")
        self.assertIn("homoglyph_punycode", names(score_message(m, RULEBOOK)))


class TestPayloadChecks(unittest.TestCase):
    def test_shortener_and_raw_ip_links(self):
        m = Message(id="5", sender="promo@deals.example",
                    subject="Offer", snippet="Claim here: https://bit.ly/3xYz")
        self.assertIn("url_obfuscation", names(score_message(m, RULEBOOK)))
        m2 = Message(id="6", sender="promo@deals.example",
                     subject="Offer", snippet="Login: http://198.51.100.42/login")
        self.assertIn("url_obfuscation", names(score_message(m2, RULEBOOK)))

    def test_credential_path_signature(self):
        m = Message(id="7", sender="it@random.example",
                    subject="Portal",
                    snippet="Sign in: https://random.example/wp-content/plugins/login.php?next=1")
        self.assertIn("credential_path", names(score_message(m, RULEBOOK)))

    def test_anchor_mismatch_when_links_present(self):
        m = RichMessage(sender="a@b.example",
                        links=[("https://chase.com/verify",
                                "https://evil.example/verify")])
        self.assertIn("anchor_mismatch", names(score_message(m, RULEBOOK)))

    def test_risky_attachment_when_present(self):
        m = RichMessage(sender="a@b.example", attachments=["invoice.docm"])
        a = score_message(m, RULEBOOK)
        self.assertIn("risky_attachment", names(a))
        self.assertGreaterEqual(a.score, 45)


class TestHeaderChecksDormantAndLive(unittest.TestCase):
    def test_auth_failure_fires_with_headers(self):
        m = RichMessage(sender="a@b.example",
                        auth_results="mx; spf=fail smtp.mailfrom=b.example; dkim=pass")
        self.assertIn("auth_failure", names(score_message(m, RULEBOOK)))

    def test_reply_to_mismatch_fires(self):
        m = RichMessage(sender="Chase <alerts@chase-secure.example>",
                        reply_to="help@gmail.com")
        self.assertIn("reply_path_mismatch",
                      names(score_message(m, RULEBOOK)))

    def test_plain_message_has_no_header_signals(self):
        m = Message(id="8", sender="friend@example.com",
                    subject="Hi", snippet="Lunch tomorrow?")
        a = score_message(m, RULEBOOK)
        self.assertEqual(a.score, 0)


class TestLayer4AndHistory(unittest.TestCase):
    def test_urgency_alone_is_below_threshold(self):
        m = Message(id="9", sender="news@site.example",
                    subject="Act now — offer ends within 24 hours",
                    snippet="Hurry, don't miss out.")
        a = score_message(m, RULEBOOK)
        self.assertIn("urgency_fear", names(a))
        self.assertLess(a.score, CANDIDATE_THRESHOLD)

    def test_first_time_sender_needs_history_and_risk(self):
        msgs = [Message(id="10", sender="new@unknown.example",
                        subject="Verify your password",
                        snippet="Enter your password to continue.")]
        hist = sender_history(msgs)
        a = score_message(msgs[0], RULEBOOK, history=hist)
        self.assertIn("first_time_sender", names(a))
        self.assertIn("sensitive_request", names(a))

    def test_blocklisted_domain_scores_and_flags(self):
        m = Message(id="11", sender="x@evil.example",
                    subject="Hi", snippet="Hello there.")
        a = score_message(m, RULEBOOK, blocklist={"evil.example"})
        self.assertIn("blocklisted_domain", names(a))
        self.assertGreaterEqual(a.score, CANDIDATE_THRESHOLD)


class TestIntegration(unittest.TestCase):
    def test_typosquat_alone_becomes_a_candidate(self):
        msgs = [Message(id="12", sender="alerts@amazom.com",
                        subject="Delivery update",
                        snippet="Your package is on its way.")]
        outcome = apply_rules(msgs, RULEBOOK)
        self.assertIn("12", outcome.candidates)
        cand = outcome.candidates["12"]
        self.assertGreaterEqual(cand.risk_score, CANDIDATE_THRESHOLD)
        self.assertIn("typosquat", cand.risk_signals)

    def test_blocklist_makes_candidate(self):
        msgs = [Message(id="13", sender="x@evil.example",
                        subject="Hi", snippet="Hello there.")]
        outcome = apply_rules(msgs, RULEBOOK, blocklist={"evil.example"})
        self.assertIn("13", outcome.candidates)

    def test_ioc_extraction(self):
        by_id = {"14": Message(
            id="14", sender="scam@evil.example", subject="Win",
            snippet="Claim at https://evil.example/win now")}
        iocs = extract_iocs(by_id, ["14"])
        self.assertEqual(iocs["domains"], ["evil.example"])
        self.assertEqual(iocs["urls"], ["https://evil.example/win"])


if __name__ == "__main__":
    unittest.main()
