"""Unit tests for the lure coverage added from the Nov 25, 2026
phishing-technique research (CISA/FBI guidance, Avanan/Cloudflare
reporting, FTC consumer alerts):

  * callback phishing — fake renewal/invoice, phone number, no link;
  * BEC money-movement instructions (wire / bank-detail changes);
  * word-boundary brand matching, so short brands (IRS, UPS) can be in
    the rulebook without 'irs' firing inside 'first';
  * the widened brand list + signal phrases (OAuth consent, device
    code, password expiry, tax refund, doc-share and delivery lures).

Run: python3 -m unittest discover tests   (from the project root)
Stdlib only, no network, $0 spent.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.risk import score_message  # noqa: E402
from src.rules import apply_rules, brand_mismatch, load_rulebook  # noqa: E402
from src.triage import Message  # noqa: E402

RULEBOOK = load_rulebook()


def names(a):
    return {s.name for s in a.signals}


class TestCallbackPhishing(unittest.TestCase):
    def test_fake_renewal_with_phone_fires(self):
        # The canonical FTC/Canary example shape.
        m = Message(
            id="1", sender="billing@secure-notify.example",
            subject="Your annual protection plan has been renewed: $399.99",
            snippet="Thank you for renewing. $399.99 will be charged to "
                    "your card within 24 hours. If you did not authorize "
                    "this renewal, call our cancellation team now at "
                    "1-800-555-0142.")
        a = score_message(m, RULEBOOK)
        self.assertIn("callback_phishing", names(a))

    def test_phone_number_alone_does_not_fire(self):
        m = Message(id="2", sender="friend@example.com",
                    subject="Dinner", snippet="Call me at 479-555-0130 "
                    "when you get a chance.")
        self.assertNotIn("callback_phishing",
                         names(score_message(m, RULEBOOK)))


class TestBEC(unittest.TestCase):
    def test_wire_instruction_fires(self):
        m = Message(id="3", sender="vendor@supplier.example",
                    subject="Updated payment details",
                    snippet="Please note our bank account has changed. "
                            "Use the new routing number for the next "
                            "wire transfer.")
        a = score_message(m, RULEBOOK)
        self.assertIn("bec_request", names(a))
        self.assertGreaterEqual(a.score, 31)


class TestBrandMatching(unittest.TestCase):
    def test_short_brand_does_not_fire_inside_other_words(self):
        m = Message(id="4", sender="news@site.example",
                    subject="First look at the new groups",
                    snippet="Here is the first edition of our newsletter.")
        self.assertIsNone(brand_mismatch(m, RULEBOOK))

    def test_irs_impersonation_fires(self):
        m = Message(id="5", sender="notice@irs-refund.example",
                    subject="IRS: your tax refund is pending",
                    snippet="Claim your tax refund after you verify "
                            "your identity.")
        self.assertEqual(brand_mismatch(m, RULEBOOK), "irs")

    def test_new_brands_present(self):
        brands = {h["brand"] for h in RULEBOOK.brand_domain_hints}
        for expected in ("microsoft", "google", "usps", "ups", "irs",
                         "docusign", "norton", "mcafee", "coinbase"):
            self.assertIn(expected, brands)

    def test_oauth_and_device_code_phrases_become_candidates(self):
        m = Message(id="6", sender="security@accounts-verify.example",
                    subject="Action needed",
                    snippet="An app has requested access to your account. "
                            "Grant access or enter the device code to "
                            "continue.")
        outcome = apply_rules([m], RULEBOOK)
        self.assertIn("6", outcome.candidates)


if __name__ == "__main__":
    unittest.main()
