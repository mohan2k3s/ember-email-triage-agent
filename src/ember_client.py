"""Ember client interface for the Triage Agent.

Two implementations:

* ``MockEmberClient`` — canned verdicts + simulated token usage. Zero cost,
  zero network. Used for all development, tests, and demo rehearsals.
* ``RealEmberClient`` — the live Meta Model API client (OpenAI-compatible,
  https://api.meta.ai/v1, model ``muse-ember-1.0``). Wired Nov 24, 2026
  after the Mac smoke tests verified the endpoint, the model id, the usage
  shape, and the pricing. The API key comes from the MODEL_API_KEY
  environment variable ONLY — never hardcoded, never written to disk, logs,
  or the cost trace.

Ember is a reasoning model: its reasoning tokens consume the max_tokens
budget and are billed as output tokens (they are already inside the API's
``completion_tokens`` — never count them twice). Verified live: with
max_tokens=60 the response content came back null (finish_reason "length");
with 500 it returned proper content. The real client's default max_tokens
values are therefore generous (see the constants below).
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

GROUPS = ("Urgent", "Action", "Keep", "Bulk-clear", "Protect")

PHISHING_LABELS = ("Safe", "Suspicious", "Dangerous")


@dataclass
class Usage:
    """Token usage for one Ember call, as reported/simulated by the client."""
    input_tokens: int
    cached_input_tokens: int = 0
    output_tokens: int = 0


@dataclass
class Verdict:
    """One classification verdict: an approval group + a one-line reason."""
    group: str
    reason: str

    def __post_init__(self):
        if self.group not in GROUPS:
            raise ValueError(f"unknown approval group: {self.group!r}")


@dataclass
class PhishingVerdict:
    """One scam-check verdict: Safe / Suspicious / Dangerous + a one-line
    plain-English reason written for a non-technical user."""
    label: str
    reason: str

    def __post_init__(self):
        if self.label not in PHISHING_LABELS:
            raise ValueError(f"unknown phishing label: {self.label!r}")


def _estimate_tokens(text: str) -> int:
    """Rough deterministic token estimate for the mock client (~4 chars/token)."""
    return max(1, len(text) // 4)


class MockEmberClient:
    """Canned-verdict stand-in for Muse Ember.

    Uses simple keyword heuristics over subject/snippet so demo runs produce
    plausible, varied groups. Simulated usage: input = estimated prompt
    tokens, output = fixed small counts. Deterministic; no randomness.
    """

    _BULK_HINTS = ("sale", "% off", "deal", "offer", "promo", "clearance",
                   "digest", "newsletter", "unsubscribe")
    _URGENT_HINTS = ("security alert", "fraud", "verify your identity",
                     "delivery exception", "action required: your account")
    _ACTION_HINTS = ("bill", "payment due", "appointment", "confirm",
                     "invoice", "rsvp", "reminder:")

    def _classify_text(self, text: str) -> Verdict:
        t = text.lower()
        if any(h in t for h in self._URGENT_HINTS):
            return Verdict("Urgent", "Time-sensitive alert from a service the user relies on.")
        if any(h in t for h in self._BULK_HINTS):
            return Verdict("Bulk-clear", "Bulk promotional mail, no personal or time-sensitive content.")
        if any(h in t for h in self._ACTION_HINTS):
            return Verdict("Action", "Needs a user task (pay, confirm, or reply), not time-critical today.")
        return Verdict("Keep", "No action needed; plausibly worth keeping.")

    def classify_sender(self, sender: str, samples: list[dict]) -> tuple[Verdict, Usage]:
        """Classify one sender from 1–3 sample messages (dicts with
        'subject' and 'snippet'). Returns (verdict, simulated usage)."""
        joined = " ".join(f"{s.get('subject', '')} {s.get('snippet', '')}" for s in samples)
        verdict = self._classify_text(joined)
        usage = Usage(
            input_tokens=_estimate_tokens(sender + joined) + 220,  # + prompt template
            cached_input_tokens=0,
            output_tokens=24,
        )
        return verdict, usage

    def batch_triage(self, messages: list[dict]) -> tuple[dict[str, Verdict], Usage]:
        """Classify a batch of messages. Returns ({id: verdict}, usage).

        Simulates prompt caching: most of the shared-instructions prefix is
        counted as cached input tokens.
        """
        verdicts: dict[str, Verdict] = {}
        body_chars = 0
        for m in messages:
            verdicts[m["id"]] = self._classify_text(
                f"{m.get('subject', '')} {m.get('snippet', '')}")
            body_chars += len(m.get("subject", "")) + len(m.get("snippet", ""))
        shared_prefix_tokens = 300  # the SHARED INSTRUCTIONS block
        body_tokens = max(1, body_chars // 4)
        usage = Usage(
            input_tokens=shared_prefix_tokens + body_tokens,
            cached_input_tokens=shared_prefix_tokens,  # prefix served from cache
            output_tokens=28 * max(1, len(messages)),
        )
        return verdicts, usage

    _PHISH_STRONG_ASK = ("verify your account", "confirm your password",
                         "enter your password", "provide your card",
                         "enter your card", "provide your bank",
                         "confirm your details", "provide your details",
                         "gift card")
    _PHISH_URGENCY = ("within 24 hours", "within 48 hours", "act now",
                      "account will be closed", "will be suspended",
                      "final notice", "immediately")

    def _check_one_phishing(self, m: dict) -> PhishingVerdict:
        t = f"{m.get('subject', '')} {m.get('snippet', '')}".lower()
        sender = m.get("sender", "")
        has_link = "http" in t or "www." in t or "click" in t
        strong_ask = next((p for p in self._PHISH_STRONG_ASK if p in t), None)
        urgent = any(p in t for p in self._PHISH_URGENCY)
        if has_link and strong_ask:
            brand = "bank" if ("bank" in t or "chase" in t) else "company"
            return PhishingVerdict(
                "Dangerous",
                f"Looks like a fake {brand} email: it asks you to {strong_ask} "
                f"through a link. Real companies never ask for this by email — "
                f"do not click anything in it.")
        if has_link and urgent:
            return PhishingVerdict(
                "Suspicious",
                f"Be careful: this email from {sender} pressures you to act "
                f"fast and click a link. Do not click it — check through the "
                f"company's real app or website instead.")
        if has_link:
            return PhishingVerdict(
                "Suspicious",
                f"Be careful: this email from {sender} asks you to click a "
                f"link. If you did not expect it, check through the company's "
                f"real app or website instead.")
        return PhishingVerdict(
            "Safe",
            f"This looks like a real email from {sender}. "
            f"No scam tricks were found in it.")

    def check_phishing(self, messages: list[dict]) -> tuple[dict[str, PhishingVerdict], Usage]:
        """Scam-check the pre-filtered suspicious subset. Returns
        ({id: PhishingVerdict}, simulated usage with the shared prompt
        prefix counted as cached input)."""
        verdicts = {m["id"]: self._check_one_phishing(m) for m in messages}
        body_chars = sum(len(m.get("subject", "")) + len(m.get("snippet", ""))
                         for m in messages)
        shared_prefix_tokens = 260  # phishing_check SHARED INSTRUCTIONS block
        usage = Usage(
            input_tokens=shared_prefix_tokens + max(1, body_chars // 4),
            cached_input_tokens=shared_prefix_tokens,
            output_tokens=30 * max(1, len(messages)),
        )
        return verdicts, usage


# --- Real Meta Model API client ---------------------------------------------
#
# Verified live from the user's Mac, Nov 24, 2026 (the build VM's egress to
# api.meta.ai is blocked, so live calls run via src/run_mac.py):
#   * POST https://api.meta.ai/v1/chat/completions, OpenAI-compatible,
#     header "Authorization: Bearer <key>".
#   * Model id: muse-ember-1.0.
#   * usage shape: {"prompt_tokens": 54, "completion_tokens": 385,
#     "total_tokens": 439,
#     "completion_tokens_details": {"reasoning_tokens": 367},
#     "prompt_tokens_details": {"cached_tokens": 0}}.

MODEL_ID = "muse-ember-1.0"
API_BASE_URL = "https://api.meta.ai/v1"
CHAT_COMPLETIONS_URL = f"{API_BASE_URL}/chat/completions"

# max_tokens defaults — GENEROUS on purpose (see module docstring: reasoning
# tokens eat the budget before any content appears). Overridable per client.
SENDER_CLASSIFY_MAX_TOKENS = 2000
BATCH_TRIAGE_MAX_TOKENS = 4000
PHISHING_CHECK_MAX_TOKENS = 3000
MAX_TOKENS_CAP = 8000  # ceiling for the _chat auto-retry's doubled budget

_PROMPTS_DIR = Path(__file__).resolve().parent.parent / "prompts"


class EmberAPIError(RuntimeError):
    """An error from the Meta Model API (HTTP failure, truncated/empty
    content, or a response that breaks the prompts' strict-JSON contract).
    Messages NEVER include the API key."""


class EmberTruncationError(EmberAPIError):
    """finish_reason 'length' with null content: the reasoning tokens ate
    the whole max_tokens budget before any answer was written. Carries the
    attempt's Usage (it was still billed) so _chat can retry with a doubled
    budget and keep the cost trace honest."""

    def __init__(self, message: str, usage: "Usage"):
        super().__init__(message)
        self.usage = usage


def _urllib_transport(url: str, headers: dict, payload: dict) -> tuple[int, dict]:
    """Default transport: one HTTPS POST via urllib. Returns
    (status, parsed_json_body). HTTP error statuses are RETURNED, not
    raised, so the client can surface the API's error code/message."""
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode("utf-8"),
        headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=180) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            return e.code, json.loads(raw)
        except json.JSONDecodeError:
            return e.code, {"raw_body": raw[:500]}
    except urllib.error.URLError as e:
        # str(URLError) carries the network reason only — never headers/key.
        raise EmberAPIError(f"Network error calling the Meta Model API: {e}")


def _format_emails(messages: list[dict]) -> str:
    blocks = []
    for m in messages:
        block = (f"ID: {m.get('id', '')}\n"
                 f"From: {m.get('sender', '')}\n"
                 f"Subject: {m.get('subject', '')}\n"
                 f"Snippet: {m.get('snippet', '')}")
        if m.get("signals"):
            # Deterministic risk signals (src/risk.py) — evidence for the
            # judge, supplied on phishing-check calls.
            block += f"\nSignals: {m['signals']}"
        blocks.append(block)
    return "\n\n".join(blocks)


class RealEmberClient:
    """Live Muse Ember client for the Meta Model API.

    Same interface as MockEmberClient: classify_sender / batch_triage /
    check_phishing, each returning (verdict(s), Usage). Prompts are loaded
    from prompts/*.txt and filled verbatim; responses are parsed as the
    strict JSON those prompts demand.

    The network call goes through an injectable ``transport`` callable —
    ``transport(url, headers, payload) -> (status, parsed_body)`` — so
    tests run entirely against canned responses. The default transport is
    urllib. The API key is read from the MODEL_API_KEY environment
    variable (or passed to the constructor by the caller, e.g. run_mac.py
    after a getpass prompt) and is used ONLY as the bearer header.
    """

    def __init__(self, api_key: str | None = None, transport=None,
                 model: str = MODEL_ID,
                 sender_max_tokens: int = SENDER_CLASSIFY_MAX_TOKENS,
                 batch_max_tokens: int = BATCH_TRIAGE_MAX_TOKENS,
                 phishing_max_tokens: int = PHISHING_CHECK_MAX_TOKENS):
        key = api_key if api_key is not None else os.environ.get("MODEL_API_KEY")
        if not key:
            raise ValueError(
                "MODEL_API_KEY is not set. Export it in the environment "
                "(or let src/run_mac.py prompt for it) — the key is never "
                "hardcoded or read from a file.")
        self._api_key = key
        self._transport = transport or _urllib_transport
        self.model = model
        self.sender_max_tokens = sender_max_tokens
        self.batch_max_tokens = batch_max_tokens
        self.phishing_max_tokens = phishing_max_tokens
        self._prompt_cache: dict[str, str] = {}

    # -- internals ---------------------------------------------------------

    def _prompt(self, name: str) -> str:
        if name not in self._prompt_cache:
            self._prompt_cache[name] = (
                _PROMPTS_DIR / name).read_text(encoding="utf-8")
        return self._prompt_cache[name]

    def _chat(self, prompt_text: str, max_tokens: int,
              purpose: str) -> tuple[dict, Usage]:
        """One chat completion, with ONE automatic retry on truncation.

        Ember is a reasoning model: on a bad draw its reasoning tokens can
        eat the whole budget and return null content (finish_reason
        "length") — seen live on the first Mac run (Nov 25, 2026), where an
        800-token sender call died this way and aborted the run. So a
        truncated attempt is retried once with a doubled budget (capped at
        MAX_TOKENS_CAP), and the returned Usage SUMS both attempts — the
        truncated one was billed too, and the cost trace stays honest.
        """
        try:
            return self._chat_once(prompt_text, max_tokens, purpose)
        except EmberTruncationError as first:
            retry_budget = min(max_tokens * 2, MAX_TOKENS_CAP)
            if retry_budget <= max_tokens:
                raise
            try:
                parsed, usage = self._chat_once(
                    prompt_text, retry_budget, purpose)
            except EmberTruncationError as second:
                raise EmberAPIError(
                    f"Ember ran out of max_tokens on {purpose} twice "
                    f"(finish_reason='length', content null): reasoning "
                    f"tokens consumed the {max_tokens}-token budget and "
                    f"the {retry_budget}-token retry budget before any "
                    f"answer was written. Raise max_tokens for this call "
                    f"and retry.") from second
            spent = first.usage
            return parsed, Usage(
                input_tokens=spent.input_tokens + usage.input_tokens,
                cached_input_tokens=(spent.cached_input_tokens
                                     + usage.cached_input_tokens),
                output_tokens=spent.output_tokens + usage.output_tokens)

    def _chat_once(self, prompt_text: str, max_tokens: int,
                   purpose: str) -> tuple[dict, Usage]:
        """A single chat completion attempt. Returns (parsed_json, usage).

        Raises EmberAPIError on HTTP errors (with the API's status, code
        and message — never the key) and on content that is not the strict
        JSON the prompt demands; raises EmberTruncationError on
        finish_reason "length" with null content.
        """
        payload = {
            "model": self.model,
            "max_tokens": max_tokens,
            "messages": [{"role": "user", "content": prompt_text}],
        }
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
        }
        status, body = self._transport(CHAT_COMPLETIONS_URL, headers, payload)

        if status != 200:
            err = body.get("error", {}) if isinstance(body, dict) else {}
            detail = err.get("message") or body.get("raw_body") or "no detail"
            code = err.get("code") or err.get("type") or "unknown"
            raise EmberAPIError(
                f"Meta Model API HTTP {status} on {purpose} "
                f"(code: {code}): {detail}")

        try:
            choice = body["choices"][0]
            content = choice["message"]["content"]
            finish_reason = choice.get("finish_reason")
        except (KeyError, IndexError, TypeError) as e:
            raise EmberAPIError(
                f"Unexpected response shape on {purpose}: missing {e!s}. "
                f"Body keys: {sorted(body) if isinstance(body, dict) else type(body)}")

        u = body.get("usage", {}) or {}
        usage = Usage(
            input_tokens=u.get("prompt_tokens", 0),
            cached_input_tokens=(
                u.get("prompt_tokens_details", {}) or {}).get("cached_tokens", 0),
            # completion_tokens ALREADY includes reasoning_tokens — do not
            # add them again (they are billed as output, counted once here).
            output_tokens=u.get("completion_tokens", 0),
        )

        if not content:
            if finish_reason == "length":
                raise EmberTruncationError(
                    f"Ember ran out of max_tokens on {purpose} "
                    f"(finish_reason='length', content null): its reasoning "
                    f"tokens consumed the whole {max_tokens}-token budget "
                    f"before any answer was written. Raise max_tokens for "
                    f"this call and retry.", usage)
            raise EmberAPIError(
                f"Ember returned empty content on {purpose} "
                f"(finish_reason={finish_reason!r}).")

        try:
            parsed = json.loads(content)
        except json.JSONDecodeError as e:
            raise EmberAPIError(
                f"Ember did not return strict JSON on {purpose}: {e}. "
                f"Content starts: {content[:120]!r}")
        return parsed, usage

    # -- the MockEmberClient interface --------------------------------------

    def classify_sender(self, sender: str, samples: list[dict]) -> tuple[Verdict, Usage]:
        lines = "\n".join(
            f"- Subject: {s.get('subject', '')}\n  Snippet: {s.get('snippet', '')}"
            for s in samples)
        prompt = (self._prompt("sender_classify.txt")
                  .replace("{sender}", sender)
                  .replace("{samples}", lines))
        parsed, usage = self._chat(prompt, self.sender_max_tokens,
                                   f"sender_classify:{sender}")
        try:
            verdict = Verdict(parsed["group"], parsed["reason"])
        except (KeyError, TypeError, ValueError) as e:
            raise EmberAPIError(
                f"Bad sender-classification JSON for {sender!r}: {e}. "
                f"Parsed: {parsed!r}")
        return verdict, usage

    def batch_triage(self, messages: list[dict]) -> tuple[dict[str, Verdict], Usage]:
        prompt = (self._prompt("batch_triage.txt")
                  .replace("{batch_size}", str(len(messages)))
                  .replace("{emails}", _format_emails(messages)))
        parsed, usage = self._chat(prompt, self.batch_max_tokens, "batch_triage")
        verdicts: dict[str, Verdict] = {}
        try:
            for item in parsed["verdicts"]:
                verdicts[item["id"]] = Verdict(item["group"], item["reason"])
        except (KeyError, TypeError, ValueError) as e:
            raise EmberAPIError(f"Bad batch-triage JSON: {e}. Parsed: {parsed!r}")
        missing = [m["id"] for m in messages if m["id"] not in verdicts]
        if missing:
            raise EmberAPIError(
                f"Batch triage returned no verdict for ids: {missing}")
        return verdicts, usage

    def check_phishing(self, messages: list[dict]) -> tuple[dict[str, PhishingVerdict], Usage]:
        prompt = (self._prompt("phishing_check.txt")
                  .replace("{count}", str(len(messages)))
                  .replace("{emails}", _format_emails(messages)))
        parsed, usage = self._chat(prompt, self.phishing_max_tokens,
                                   "phishing_check")
        verdicts: dict[str, PhishingVerdict] = {}
        try:
            for item in parsed["verdicts"]:
                verdicts[item["id"]] = PhishingVerdict(item["label"],
                                                       item["reason"])
        except (KeyError, TypeError, ValueError) as e:
            raise EmberAPIError(f"Bad phishing-check JSON: {e}. Parsed: {parsed!r}")
        missing = [m["id"] for m in messages if m["id"] not in verdicts]
        if missing:
            raise EmberAPIError(
                f"Phishing check returned no verdict for ids: {missing}")
        return verdicts, usage
