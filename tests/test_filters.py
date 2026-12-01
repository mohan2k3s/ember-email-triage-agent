"""Tests for the Gmail filter plan builder (src/filters.py).

The guardrails under test (build plan, "Execution capability: Gmail
filters"):
  * ONLY Bulk-clear senders whose verdict came from a deterministic rule
    (never_opened / gmail_spam) are eligible.
  * Protect senders are NEVER eligible — sender-level veto, even when
    other mail from the same sender was rule-cleared into Bulk-clear.
  * Ember-judgment-only senders (no rule verdict) get no filter.
  * Senders are deduped, worst offenders first, and a max_filters budget
    cuts (and reports) the overflow.
  * Specs carry the users.settings.filters resource shape.
  * The CLI is dry-run by default: it prints and writes nothing.
"""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from src.filters import build_filter_plan, main as filters_main
from src.family import run_family
from src.triage import execute_approved, run_triage
from src.mock_data import messages_for


def _msg(sender):
    return {"sender": sender, "subject": "", "snippet": "",
            "date": "2026-11-20", "labels": [], "opened_count": 0}


def _output(groups, rule_verdicts, senders):
    """Minimal family-output-shaped dict from compact test data."""
    return {
        "mailbox_id": "test",
        "groups": groups,
        "rule_verdicts": rule_verdicts,
        "messages": {mid: _msg(s) for mid, s in senders.items()},
    }


def _senders_in(plan):
    return [f["sender"] for f in plan["filters"]]


class EligibilityTest(unittest.TestCase):
    def test_never_opened_and_spam_senders_are_in(self):
        out = _output(
            groups={"Bulk-clear": ["a1", "a2", "b1"], "Protect": []},
            rule_verdicts={"a1": "never_opened", "a2": "never_opened",
                           "b1": "gmail_spam"},
            senders={"a1": "promos@a.example", "a2": "promos@a.example",
                     "b1": "junk@b.example"})
        plan = build_filter_plan(out)
        self.assertEqual(set(_senders_in(plan)),
                         {"promos@a.example", "junk@b.example"})

    def test_ember_only_sender_is_out(self):
        # Bulk-clear with NO rule verdict = sender/batched Ember judgment.
        out = _output(
            groups={"Bulk-clear": ["e1", "e2"], "Protect": []},
            rule_verdicts={},
            senders={"e1": "deals@store.example", "e2": "deals@store.example"})
        plan = build_filter_plan(out)
        self.assertEqual(plan["filters"], [])
        self.assertEqual(plan["eligible_sender_count"], 0)

    def test_unknown_rule_name_is_out(self):
        out = _output(
            groups={"Bulk-clear": ["x1"], "Protect": []},
            rule_verdicts={"x1": "some_future_rule"},
            senders={"x1": "x@x.example"})
        self.assertEqual(build_filter_plan(out)["filters"], [])

    def test_rule_cleared_sender_outside_bulk_clear_is_out(self):
        # A rule verdict only counts for messages actually in Bulk-clear.
        out = _output(
            groups={"Bulk-clear": [], "Keep": ["k1"], "Protect": []},
            rule_verdicts={"k1": "never_opened"},
            senders={"k1": "keep@k.example"})
        self.assertEqual(build_filter_plan(out)["filters"], [])

    def test_protect_sender_never_in_even_if_bulk_cleared_elsewhere(self):
        # Same sender: one message rule-cleared into Bulk-clear, another
        # sitting in Protect. The Protect veto is sender-level: NO filter.
        out = _output(
            groups={"Bulk-clear": ["c1", "c2", "ok1"],
                    "Protect": ["c3"]},
            rule_verdicts={"c1": "never_opened", "c2": "never_opened",
                           "ok1": "gmail_spam"},
            senders={"c1": "mixed@scam.example", "c2": "mixed@scam.example",
                     "c3": "mixed@scam.example", "ok1": "junk@ok.example"})
        plan = build_filter_plan(out)
        self.assertEqual(_senders_in(plan), ["junk@ok.example"])
        self.assertEqual(plan["eligible_sender_count"], 1)


class PlanShapeTest(unittest.TestCase):
    def setUp(self):
        self.out = _output(
            groups={"Bulk-clear": ["a1", "a2", "a3", "b1", "c1"],
                    "Protect": []},
            rule_verdicts={"a1": "never_opened", "a2": "never_opened",
                           "a3": "never_opened", "b1": "gmail_spam",
                           "c1": "gmail_spam"},
            senders={"a1": "big@a.example", "a2": "big@a.example",
                     "a3": "big@a.example", "b1": "mid@b.example",
                     "c1": "aaa@c.example"})
        self.plan = build_filter_plan(self.out)

    def test_dedupe_and_counts(self):
        by_sender = {f["sender"]: f for f in self.plan["filters"]}
        self.assertEqual(len(by_sender), 3)  # 5 messages -> 3 senders
        self.assertEqual(by_sender["big@a.example"]["message_count"], 3)
        self.assertEqual(by_sender["big@a.example"]["rules"], ["never_opened"])
        self.assertEqual(self.plan["eligible_sender_count"], 3)
        self.assertEqual(self.plan["planned_filter_count"], 3)
        self.assertEqual(self.plan["cut_by_budget_count"], 0)

    def test_worst_offenders_first_then_sender_order(self):
        self.assertEqual(_senders_in(self.plan),
                         ["big@a.example", "aaa@c.example", "mid@b.example"])

    def test_gmail_resource_shape(self):
        for spec in self.plan["filters"]:
            resource = spec["filter"]
            self.assertEqual(resource["criteria"], {"from": spec["sender"]})
            self.assertEqual(resource["action"],
                             {"addLabelIds": ["TRASH"]})

    def test_summary_line(self):
        spec = self.plan["filters"][0]
        self.assertEqual(
            spec["summary"],
            "Auto-delete all future mail from big@a.example — "
            "you approved this sender for bulk-clear")

    def test_display_name_sender_reduced_to_address(self):
        out = _output(
            groups={"Bulk-clear": ["n1"], "Protect": []},
            rule_verdicts={"n1": "gmail_spam"},
            senders={"n1": "Prize Team <win@prizes.example>"})
        plan = build_filter_plan(out)
        self.assertEqual(_senders_in(plan), ["win@prizes.example"])
        self.assertEqual(plan["filters"][0]["filter"]["criteria"],
                         {"from": "win@prizes.example"})

    def test_missing_messages_map_raises(self):
        with self.assertRaises(ValueError):
            build_filter_plan({"groups": {"Bulk-clear": []},
                               "rule_verdicts": {}})


class BudgetTest(unittest.TestCase):
    def setUp(self):
        senders, groups, verdicts = {}, {"Bulk-clear": [], "Protect": []}, {}
        for sender, n in (("five@x.example", 5), ("three@x.example", 3),
                          ("one@x.example", 1)):
            for i in range(n):
                mid = f"{sender}-{i}"
                senders[mid] = sender
                groups["Bulk-clear"].append(mid)
                verdicts[mid] = "never_opened"
        self.out = _output(groups, verdicts, senders)

    def test_budget_keeps_worst_offenders_and_reports_cut(self):
        plan = build_filter_plan(self.out, max_filters=2)
        self.assertEqual(_senders_in(plan),
                         ["five@x.example", "three@x.example"])
        self.assertEqual(plan["eligible_sender_count"], 3)
        self.assertEqual(plan["planned_filter_count"], 2)
        self.assertEqual(plan["cut_by_budget_count"], 1)
        self.assertEqual(plan["cut_by_budget_senders"], ["one@x.example"])

    def test_default_budget_is_20(self):
        plan = build_filter_plan(self.out)
        self.assertEqual(plan["max_filters"], 20)
        self.assertEqual(plan["planned_filter_count"], 3)

    def test_zero_budget_plans_nothing_but_reports_all_cut(self):
        plan = build_filter_plan(self.out, max_filters=0)
        self.assertEqual(plan["filters"], [])
        self.assertEqual(plan["cut_by_budget_count"], 3)


class CliTest(unittest.TestCase):
    def _write_input(self, tmp):
        path = Path(tmp) / "box.json"
        path.write_text(json.dumps(_output(
            groups={"Bulk-clear": ["a1"], "Protect": []},
            rule_verdicts={"a1": "never_opened"},
            senders={"a1": "promos@a.example"})), encoding="utf-8")
        return path

    def test_cli_prints_and_writes_nothing_by_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write_input(tmp)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = filters_main(["--input", str(path)])
            self.assertEqual(rc, 0)
            self.assertIn("promos@a.example", buf.getvalue())
            self.assertEqual([p.name for p in Path(tmp).iterdir()],
                             ["box.json"])  # nothing written

    def test_cli_write_creates_plan_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write_input(tmp)
            with contextlib.redirect_stdout(io.StringIO()):
                rc = filters_main(["--input", str(path), "--write"])
            self.assertEqual(rc, 0)
            written = Path(tmp) / "box.filters.json"
            self.assertTrue(written.exists())
            plan = json.loads(written.read_text(encoding="utf-8"))
            self.assertEqual(plan["planned_filter_count"], 1)


class MockMailboxIntegrationTest(unittest.TestCase):
    """End-to-end over the shipped mock family outputs."""

    def test_mohan_plan(self):
        with tempfile.TemporaryDirectory() as tmp:
            outputs = run_family(out_dir=tmp)
            plan = build_filter_plan(outputs["mohan"])
        # shopmart (never-opened x6) first; the two spam senders after,
        # in sender order. deals@store.example was Ember-judged -> out.
        self.assertEqual(_senders_in(plan),
                         ["promos@shopmart.example",
                          "lottery@prize-wins.example",
                          "promo@miracle-pills.example"])
        self.assertEqual(plan["filters"][0]["message_count"], 6)
        self.assertEqual(plan["filters"][0]["rules"], ["never_opened"])
        self.assertEqual(plan["cut_by_budget_count"], 0)

    def test_wife_plan(self):
        with tempfile.TemporaryDirectory() as tmp:
            outputs = run_family(out_dir=tmp)
            plan = build_filter_plan(outputs["wife"])
        self.assertEqual(_senders_in(plan),
                         ["news@willowbrook.example",
                          "winner@instant-prize.example"])
        # The fake-Netflix Protect sender appears nowhere in the plan.
        self.assertNotIn("billing@netflix-support.example",
                         _senders_in(plan))


class ExecuteApprovedDryRunTest(unittest.TestCase):
    def test_real_execution_needs_a_gmail_layer(self):
        result = run_triage(messages_for("mohan"))
        with self.assertRaises(ValueError):
            execute_approved(result, ["Bulk-clear"], gmail_layer=None,
                             messages=messages_for("mohan"))

    def test_protect_is_never_executable(self):
        result = run_triage(messages_for("mohan"))
        with self.assertRaises(ValueError):
            execute_approved(result, ["Protect"], gmail_layer=None,
                             dry_run=True, messages=messages_for("mohan"))

    def test_dry_run_returns_filter_plan_and_executes_nothing(self):
        messages = messages_for("mohan")
        result = run_triage(messages)
        report = execute_approved(result, ["Bulk-clear"], gmail_layer=None,
                                  dry_run=True, messages=messages)
        self.assertTrue(report["dry_run"])
        plan = report["filter_plan"]
        self.assertIsNotNone(plan)
        self.assertEqual(plan["planned_filter_count"], 3)
        self.assertEqual(plan["filters"][0]["sender"],
                         "promos@shopmart.example")

    def test_dry_run_without_bulk_clear_has_no_filter_plan(self):
        messages = messages_for("mohan")
        result = run_triage(messages)
        report = execute_approved(result, ["Keep"], gmail_layer=None,
                                  dry_run=True, messages=messages)
        self.assertIsNone(report["filter_plan"])


if __name__ == "__main__":
    unittest.main()
