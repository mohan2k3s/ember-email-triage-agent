"""Unit tests for src/cost_counter.py — pricing math and budget guard.

Run: python3 -m unittest discover tests   (from the project root)
Stdlib only.
"""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.cost_counter import (  # noqa: E402
    BudgetExceededError,
    CostLedger,
    compute_cost,
)


class TestComputeCost(unittest.TestCase):
    def test_normal_tier_math(self):
        # 200k input, 0 cached, 200k output at standard rates:
        # 200k @ $0.10/1M = $0.02; 200k @ $0.50/1M = $0.10
        cost, tier = compute_cost(200_000, 0, 200_000)
        self.assertEqual(tier, "standard")
        self.assertAlmostEqual(cost, 0.12, places=9)

    def test_small_typical_call(self):
        # ~700 in / 90 out — the naive per-email call from the application
        cost, tier = compute_cost(700, 0, 90)
        self.assertEqual(tier, "standard")
        self.assertAlmostEqual(cost, 0.00007 + 0.000045, places=9)

    def test_cached_token_pricing(self):
        # 200k input, half cached: 100k @ $0.10/1M + 100k @ $0.004/1M, no output
        cost, tier = compute_cost(200_000, 100_000, 0)
        self.assertEqual(tier, "standard")
        self.assertAlmostEqual(cost, 0.01 + 0.0004, places=9)

    def test_fully_cached_input(self):
        cost, _ = compute_cost(200_000, 200_000, 0)
        self.assertAlmostEqual(cost, 200_000 * 0.004 / 1e6, places=9)

    def test_exactly_200k_stays_standard(self):
        cost, tier = compute_cost(200_000, 0, 0)
        self.assertEqual(tier, "standard")
        self.assertAlmostEqual(cost, 0.02, places=9)

    def test_above_200k_reprices_whole_request(self):
        # 200,001 input tokens: EVERYTHING (incl. output) at high rates
        cost, tier = compute_cost(200_001, 0, 1_000_000)
        self.assertEqual(tier, "high")
        self.assertAlmostEqual(cost, 200_001 * 0.30 / 1e6 + 1.50, places=9)

    def test_above_200k_cached_also_repriced(self):
        cost, tier = compute_cost(300_000, 100_000, 0)
        self.assertEqual(tier, "high")
        self.assertAlmostEqual(
            cost, 200_000 * 0.30 / 1e6 + 100_000 * 0.012 / 1e6, places=9)

    def test_invalid_cached_raises(self):
        with self.assertRaises(ValueError):
            compute_cost(100, 101, 0)


class TestBudgetGuard(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.trace = Path(self.tmp) / "trace.jsonl"

    def test_warn_at_six(self):
        ledger = CostLedger(self.trace)
        self.assertFalse(ledger.warned)
        # $5.9999 of spend: 59,999,000 input tokens at standard rate... too
        # big per call (>200K reprices). Use many standard-tier calls instead:
        # each call: 200k in + 0 out = $0.02. 300 calls = $6.00.
        for _ in range(299):
            ledger.record("test", 200_000, 0, 0)
        self.assertFalse(ledger.warned)  # $5.98 < $6
        ledger.record("test", 200_000, 0, 0)  # $6.00 exactly
        self.assertTrue(ledger.warned)
        self.assertAlmostEqual(ledger.total_usd, 6.00, places=6)

    def test_hard_stop_at_ten(self):
        ledger = CostLedger(self.trace, cap_usd=0.05, warn_usd=0.03)
        ledger.record("test", 200_000, 0, 0)   # $0.02
        ledger.record("test", 200_000, 0, 0)   # $0.04 — warn, no raise
        with self.assertRaises(BudgetExceededError):
            ledger.record("test", 200_000, 0, 0)  # $0.06 > $0.05 cap
        # The crossing call is still in the trace (logged before stopping)
        self.assertAlmostEqual(ledger.total_usd, 0.06, places=6)
        lines = self.trace.read_text().strip().splitlines()
        self.assertEqual(len(lines), 3)

    def test_trace_reload_preserves_total(self):
        ledger = CostLedger(self.trace)
        ledger.record("sender_classify:a@b.c", 1000, 0, 24)
        ledger.record("batch_triage:0", 5000, 300, 560)
        total = ledger.total_usd
        reloaded = CostLedger(self.trace)
        self.assertAlmostEqual(reloaded.total_usd, total, places=9)
        self.assertEqual(len(reloaded.entries), 2)


if __name__ == "__main__":
    unittest.main()
