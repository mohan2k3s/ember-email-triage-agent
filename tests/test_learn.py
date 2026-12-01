"""Unit tests for the self-learning loop (src/learn.py, user-set
Nov 25, 2026): the agent improves its own detection from confirmed
outcomes — bounded signal-weight tuning, miss mining into learned
patterns, and confirmed-phish domain capture — without any human
handing it new instructions, and without ever touching execution.

Run: python3 -m unittest discover tests   (from the project root)
Stdlib only, no network, $0 spent.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.learn import empty_learning, update_learning  # noqa: E402
from src.risk import score_message  # noqa: E402
from src.rules import apply_rules, load_rulebook  # noqa: E402
from src.triage import Message  # noqa: E402

RULEBOOK = load_rulebook()


def msg(mid, sender, subject, snippet=""):
    return Message(id=mid, sender=sender, subject=subject, snippet=snippet)


class TestWeightTuning(unittest.TestCase):
    def _results(self, ids_signals):
        return {"risk_signals": ids_signals,
                "risk_scores": {i: 40 for i in ids_signals}}

    def test_false_alarm_heavy_signal_steps_down(self):
        results = self._results({f"m{i}": ["url_obfuscation"]
                                 for i in range(3)})
        decisions = {"false_alarm": ["m0", "m1", "m2"]}
        store, log = update_learning(empty_learning(), results,
                                     decisions, {})
        self.assertEqual(
            store["weight_multipliers"]["url_obfuscation"], 0.8)
        self.assertTrue(any("url_obfuscation" in line for line in log))

    def test_weight_floor_is_respected(self):
        store = empty_learning()
        store["weight_multipliers"]["url_obfuscation"] = 0.55
        results = self._results({f"m{i}": ["url_obfuscation"]
                                 for i in range(3)})
        decisions = {"false_alarm": ["m0", "m1", "m2"]}
        store, _ = update_learning(store, results, decisions, {})
        self.assertEqual(
            store["weight_multipliers"]["url_obfuscation"], 0.5)

    def test_too_few_outcomes_change_nothing(self):
        results = self._results({"m0": ["url_obfuscation"]})
        decisions = {"false_alarm": ["m0"]}
        store, log = update_learning(empty_learning(), results,
                                     decisions, {})
        self.assertEqual(store["weight_multipliers"], {})

    def test_multiplier_changes_real_scores(self):
        m = msg("1", "promo@deals.example", "Offer",
                "Claim: https://bit.ly/xyz")
        base = score_message(m, RULEBOOK)
        tuned = score_message(m, RULEBOOK,
                              weight_mult={"url_obfuscation": 0.5})
        self.assertLess(tuned.score, base.score)


class TestMissMining(unittest.TestCase):
    def test_missed_scam_subject_is_learned_and_fires(self):
        scam = msg("s1", "x@evil.example",
                   "Your account will be locked today",
                   "Nothing the current signals catch.")
        kept = [msg(f"k{i}", "friend@example.com", f"Hello number {i}")
                for i in range(5)]
        by_id = {m.id: m for m in [scam] + kept}
        results = {"risk_signals": {}, "risk_scores": {}}
        decisions = {"confirmed_phish": ["s1"]}
        store, log = update_learning(empty_learning(), results,
                                     decisions, by_id)
        self.assertTrue(store["learned_phrases"])
        self.assertIn("evil.example", store["phish_domains"])
        # A future lookalike now becomes a candidate via learning.
        future = msg("f1", "y@other.example",
                     "Your account will be locked today",
                     "Please note this notice.")
        outcome = apply_rules([future], RULEBOOK, learning=store)
        self.assertIn("f1", outcome.candidates)
        cand = outcome.candidates["f1"]
        self.assertIn("learned_pattern", cand.risk_signals)

    def test_common_phrase_is_not_learned(self):
        # The flagged subject's pattern also appears in 3+ unflagged
        # messages -> common mail language, rejected.
        flagged = msg("s1", "x@evil.example", "Your receipt is ready",
                      "")
        others = [msg(f"k{i}", "shop@store.example",
                      "Your receipt is ready") for i in range(3)]
        by_id = {m.id: m for m in [flagged] + others}
        results = {"risk_signals": {}, "risk_scores": {}}
        decisions = {"confirmed_spam": ["s1"]}
        store, _ = update_learning(empty_learning(), results,
                                   decisions, by_id)
        self.assertEqual(store["learned_phrases"], [])


if __name__ == "__main__":
    unittest.main()
