"""Unit tests for the RealEmberClient in src/ember_client.py.

ALL tests run against a fake transport returning canned responses in the
shape verified live from the user's Mac on Nov 24, 2026 — NO real API
calls, no network, $0 spent.

Run: python3 -m unittest discover tests   (from the project root)
Stdlib only.
"""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.cost_counter import CostLedger, compute_cost  # noqa: E402
from src.ember_client import (  # noqa: E402
    BATCH_TRIAGE_MAX_TOKENS,
    CHAT_COMPLETIONS_URL,
    MODEL_ID,
    PHISHING_CHECK_MAX_TOKENS,
    SENDER_CLASSIFY_MAX_TOKENS,
    EmberAPIError,
    PhishingVerdict,
    RealEmberClient,
    Verdict,
)

TEST_KEY = "test-key-0000000000-not-a-real-key"


def chat_body(content, prompt_tokens=54, completion_tokens=385,
              cached_tokens=0, reasoning_tokens=367, finish_reason="stop"):
    """A canned chat-completion body in the verified live usage shape."""
    return {
        "id": "chatcmpl-test",
        "object": "chat.completion",
        "model": MODEL_ID,
        "choices": [{"index": 0, "finish_reason": finish_reason,
                     "message": {"role": "assistant", "content": content}}],
        "usage": {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
            "completion_tokens_details": {"reasoning_tokens": reasoning_tokens},
            "prompt_tokens_details": {"cached_tokens": cached_tokens},
        },
    }


class FakeTransport:
    """Injectable transport: records every call, replays queued responses."""

    def __init__(self, responses):
        self._responses = list(responses)  # list of (status, body)
        self.calls = []                    # list of (url, headers, payload)

    def __call__(self, url, headers, payload):
        self.calls.append((url, headers, payload))
        if not self._responses:
            raise AssertionError("FakeTransport ran out of canned responses")
        return self._responses.pop(0)


def ok_client(body, **kwargs):
    transport = FakeTransport([(200, body)])
    client = RealEmberClient(api_key=TEST_KEY, transport=transport, **kwargs)
    return client, transport


class TestKeyHandling(unittest.TestCase):
    def test_missing_key_raises_clear_error(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(ValueError) as ctx:
                RealEmberClient(transport=FakeTransport([]))
        self.assertIn("MODEL_API_KEY", str(ctx.exception))

    def test_key_read_from_env(self):
        body = chat_body('{"group": "Keep", "reason": "Worth keeping."}')
        transport = FakeTransport([(200, body)])
        with mock.patch.dict(os.environ, {"MODEL_API_KEY": TEST_KEY}):
            client = RealEmberClient(transport=transport)
        client.classify_sender("a@b.example", [{"subject": "Hi", "snippet": "x"}])
        _, headers, _ = transport.calls[0]
        self.assertEqual(headers["Authorization"], f"Bearer {TEST_KEY}")

    def test_key_never_in_payload_or_trace(self):
        body = chat_body('{"group": "Keep", "reason": "Worth keeping."}')
        client, transport = ok_client(body)
        client.classify_sender("a@b.example", [{"subject": "Hi", "snippet": "x"}])
        _, headers, payload = transport.calls[0]
        self.assertNotIn(TEST_KEY, json.dumps(payload))
        self.assertEqual(headers["Authorization"], f"Bearer {TEST_KEY}")


class TestClassifySender(unittest.TestCase):
    def test_request_shape_and_parse(self):
        body = chat_body('{"group": "Bulk-clear", "reason": "Daily deal blasts."}')
        client, transport = ok_client(body)
        verdict, usage = client.classify_sender(
            "deals@shop.example",
            [{"subject": "50% OFF EVERYTHING", "snippet": "Today only"}])
        url, headers, payload = transport.calls[0]
        self.assertEqual(url, CHAT_COMPLETIONS_URL)
        self.assertEqual(payload["model"], MODEL_ID)
        self.assertEqual(payload["max_tokens"], SENDER_CLASSIFY_MAX_TOKENS)
        self.assertEqual(SENDER_CLASSIFY_MAX_TOKENS, 2000)
        content = payload["messages"][0]["content"]
        self.assertIn("deals@shop.example", content)
        self.assertIn("50% OFF EVERYTHING", content)
        self.assertEqual(verdict, Verdict("Bulk-clear", "Daily deal blasts."))
        self.assertEqual(usage.input_tokens, 54)
        self.assertEqual(usage.output_tokens, 385)

    def test_max_tokens_overridable(self):
        body = chat_body('{"group": "Keep", "reason": "Ok."}')
        client, transport = ok_client(body, sender_max_tokens=1234)
        client.classify_sender("a@b.example", [{"subject": "s", "snippet": "x"}])
        self.assertEqual(transport.calls[0][2]["max_tokens"], 1234)


class TestUsageAndCost(unittest.TestCase):
    def test_cached_tokens_and_no_reasoning_double_count(self):
        body = chat_body(
            '{"verdicts": [{"id": "m1", "group": "Keep", "reason": "Ok."}]}',
            prompt_tokens=1000, completion_tokens=385, cached_tokens=800,
            reasoning_tokens=367)
        client, _ = ok_client(body)
        _, usage = client.batch_triage(
            [{"id": "m1", "sender": "a@b.example", "subject": "s", "snippet": "x"}])
        self.assertEqual(usage.input_tokens, 1000)
        self.assertEqual(usage.cached_input_tokens, 800)
        # completion_tokens already includes the 367 reasoning tokens:
        self.assertEqual(usage.output_tokens, 385)

        trace = Path(tempfile.mkdtemp()) / "trace.jsonl"
        ledger = CostLedger(trace)
        entry = ledger.record("batch_triage:0", usage.input_tokens,
                              usage.cached_input_tokens, usage.output_tokens)
        expected, _ = compute_cost(1000, 800, 385)
        self.assertAlmostEqual(entry.cost_usd, round(expected, 6), places=6)
        double_counted, _ = compute_cost(1000, 800, 385 + 367)
        self.assertNotAlmostEqual(entry.cost_usd, round(double_counted, 6),
                                  places=6)
        # And the key never lands in the trace file.
        self.assertNotIn(TEST_KEY, trace.read_text(encoding="utf-8"))


class TestBatchTriage(unittest.TestCase):
    MSGS = [
        {"id": "m1", "sender": "a@b.example", "subject": "Bill due", "snippet": "Pay now"},
        {"id": "m2", "sender": "c@d.example", "subject": "Sale!", "snippet": "50% off"},
    ]

    def test_batch_parse_and_max_tokens(self):
        body = chat_body(json.dumps({"verdicts": [
            {"id": "m1", "group": "Action", "reason": "Bill to pay."},
            {"id": "m2", "group": "Bulk-clear", "reason": "Sale blast."},
        ]}))
        client, transport = ok_client(body)
        verdicts, _ = client.batch_triage(self.MSGS)
        self.assertEqual(transport.calls[0][2]["max_tokens"],
                         BATCH_TRIAGE_MAX_TOKENS)
        self.assertEqual(BATCH_TRIAGE_MAX_TOKENS, 4000)
        self.assertEqual(verdicts["m1"].group, "Action")
        self.assertEqual(verdicts["m2"].group, "Bulk-clear")

    def test_missing_verdict_id_raises(self):
        body = chat_body(json.dumps({"verdicts": [
            {"id": "m1", "group": "Action", "reason": "Bill to pay."}]}))
        client, _ = ok_client(body)
        with self.assertRaises(EmberAPIError) as ctx:
            client.batch_triage(self.MSGS)
        self.assertIn("m2", str(ctx.exception))


class TestPhishingCheck(unittest.TestCase):
    def test_phishing_parse_and_max_tokens(self):
        body = chat_body(json.dumps({"verdicts": [
            {"id": "p1", "label": "Dangerous",
             "reason": "Looks like a fake bank email. Do not click anything in it."},
            {"id": "p2", "label": "Safe", "reason": "A real email."},
        ]}))
        client, transport = ok_client(body)
        msgs = [
            {"id": "p1", "sender": "x@y.example", "subject": "Verify", "snippet": "click"},
            {"id": "p2", "sender": "a@b.example", "subject": "Hi", "snippet": "hello"},
        ]
        verdicts, _ = client.check_phishing(msgs)
        self.assertEqual(transport.calls[0][2]["max_tokens"],
                         PHISHING_CHECK_MAX_TOKENS)
        self.assertEqual(PHISHING_CHECK_MAX_TOKENS, 3000)
        self.assertIsInstance(verdicts["p1"], PhishingVerdict)
        self.assertEqual(verdicts["p1"].label, "Dangerous")
        self.assertEqual(verdicts["p2"].label, "Safe")


class TestErrorPaths(unittest.TestCase):
    def test_length_with_null_content_raises_helpful_error(self):
        # Both the first attempt AND the doubled-budget retry truncate:
        # the helpful error still surfaces (with "length" and "max_tokens").
        body = chat_body(None, finish_reason="length",
                         completion_tokens=60, reasoning_tokens=58)
        transport = FakeTransport([(200, body), (200, body)])
        client = RealEmberClient(api_key=TEST_KEY, transport=transport)
        with self.assertRaises(EmberAPIError) as ctx:
            client.classify_sender("a@b.example",
                                   [{"subject": "s", "snippet": "x"}])
        msg = str(ctx.exception)
        self.assertIn("length", msg)
        self.assertIn("max_tokens", msg)
        self.assertNotIn(TEST_KEY, msg)
        self.assertEqual(len(transport.calls), 2)
        self.assertEqual(transport.calls[1][2]["max_tokens"],
                         SENDER_CLASSIFY_MAX_TOKENS * 2)

    def test_truncation_retries_with_doubled_budget_and_sums_usage(self):
        # The live Nov 25 failure mode: attempt 1 truncates (reasoning ate
        # the budget), the retry answers. Usage sums BOTH attempts — the
        # truncated one was billed too.
        truncated = chat_body(None, finish_reason="length",
                              prompt_tokens=54, completion_tokens=2000,
                              reasoning_tokens=2000)
        answered = chat_body('{"group": "Keep", "reason": "Worth keeping."}',
                             prompt_tokens=54, completion_tokens=385,
                             reasoning_tokens=367)
        transport = FakeTransport([(200, truncated), (200, answered)])
        client = RealEmberClient(api_key=TEST_KEY, transport=transport)
        verdict, usage = client.classify_sender(
            "a@b.example", [{"subject": "s", "snippet": "x"}])
        self.assertEqual(verdict.group, "Keep")
        self.assertEqual(len(transport.calls), 2)
        self.assertEqual(usage.input_tokens, 108)
        self.assertEqual(usage.output_tokens, 2385)

    def test_http_error_surfaces_status_and_api_code(self):
        body = {"error": {"code": "invalid_api_key",
                          "message": "Unauthorized",
                          "type": "authentication_error"}}
        transport = FakeTransport([(401, body)])
        client = RealEmberClient(api_key=TEST_KEY, transport=transport)
        with self.assertRaises(EmberAPIError) as ctx:
            client.classify_sender("a@b.example",
                                   [{"subject": "s", "snippet": "x"}])
        msg = str(ctx.exception)
        self.assertIn("401", msg)
        self.assertIn("invalid_api_key", msg)
        self.assertIn("Unauthorized", msg)
        self.assertNotIn(TEST_KEY, msg)

    def test_non_json_content_raises(self):
        body = chat_body("Sorry, I cannot help with that.")
        client, _ = ok_client(body)
        with self.assertRaises(EmberAPIError) as ctx:
            client.classify_sender("a@b.example",
                                   [{"subject": "s", "snippet": "x"}])
        self.assertIn("strict JSON", str(ctx.exception))
        self.assertNotIn(TEST_KEY, str(ctx.exception))

    def test_unknown_group_in_response_raises(self):
        body = chat_body('{"group": "Whatever", "reason": "Nope."}')
        client, _ = ok_client(body)
        with self.assertRaises(EmberAPIError):
            client.classify_sender("a@b.example",
                                   [{"subject": "s", "snippet": "x"}])


if __name__ == "__main__":
    unittest.main()
