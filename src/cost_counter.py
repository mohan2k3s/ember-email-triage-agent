"""Token/cost ledger for the Muse Ember Triage Agent.

Pricing (Meta Model API, Muse Ember — re-verify on the first smoke test):
  * Request input <= 200,000 tokens (standard tier):
        input  $0.10  / 1M tokens
        cached $0.004 / 1M tokens
        output $0.50  / 1M tokens
  * Request input > 200,000 tokens: the WHOLE request reprices to
        input  $0.30  / 1M tokens
        cached $0.012 / 1M tokens
        output $1.50  / 1M tokens

`cached_input_tokens` is the portion of `input_tokens` served from the prompt
cache; the remainder of the input is billed at the plain input rate.

Every recorded call is appended to a JSONL trace file:
    {timestamp, purpose, input_tokens, cached_input_tokens, output_tokens,
     tier, cost_usd, running_total_usd}

Budget guard: warn at $6 (the plan target ceiling), hard-stop exception at
$10 (the hackathon hard cap, which includes ALL testing).
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

TIER_THRESHOLD = 200_000  # input tokens; above this the whole request reprices

STANDARD_RATES = {"input": 0.10, "cached": 0.004, "output": 0.50}   # per 1M tokens
HIGH_RATES = {"input": 0.30, "cached": 0.012, "output": 1.50}       # per 1M tokens

DEFAULT_CAP_USD = 10.00
DEFAULT_WARN_USD = 6.00


class BudgetExceededError(RuntimeError):
    """Raised when a recorded call pushes total spend over the hard cap."""


def compute_cost(input_tokens: int, cached_input_tokens: int = 0,
                 output_tokens: int = 0) -> tuple[float, str]:
    """Return (cost_usd, tier_name) for one request.

    The tier is decided by TOTAL input tokens (cached tokens are part of the
    input). Above 200K input tokens the whole request — input, cached, and
    output — is billed at the high rates.
    """
    if input_tokens < 0 or output_tokens < 0:
        raise ValueError("token counts cannot be negative")
    if cached_input_tokens < 0 or cached_input_tokens > input_tokens:
        raise ValueError("cached_input_tokens must be between 0 and input_tokens")

    if input_tokens > TIER_THRESHOLD:
        rates, tier = HIGH_RATES, "high"
    else:
        rates, tier = STANDARD_RATES, "standard"

    uncached = input_tokens - cached_input_tokens
    cost = (
        uncached * rates["input"]
        + cached_input_tokens * rates["cached"]
        + output_tokens * rates["output"]
    ) / 1_000_000
    return cost, tier


@dataclass
class LedgerEntry:
    timestamp: str
    purpose: str
    input_tokens: int
    cached_input_tokens: int
    output_tokens: int
    tier: str
    cost_usd: float
    running_total_usd: float

    def to_dict(self) -> dict:
        return {
            "timestamp": self.timestamp,
            "purpose": self.purpose,
            "input_tokens": self.input_tokens,
            "cached_input_tokens": self.cached_input_tokens,
            "output_tokens": self.output_tokens,
            "tier": self.tier,
            "cost_usd": round(self.cost_usd, 6),
            "running_total_usd": round(self.running_total_usd, 6),
        }


class CostLedger:
    """Append-only spend ledger backed by a JSONL trace file."""

    def __init__(self, trace_path: str | Path,
                 cap_usd: float = DEFAULT_CAP_USD,
                 warn_usd: float = DEFAULT_WARN_USD):
        self.trace_path = Path(trace_path)
        self.cap_usd = cap_usd
        self.warn_usd = warn_usd
        self.total_usd = 0.0
        self.entries: list[LedgerEntry] = []
        self.warned = False
        if self.trace_path.exists():
            self._load_existing()

    def _load_existing(self) -> None:
        for line in self.trace_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            d = json.loads(line)
            self.entries.append(LedgerEntry(
                timestamp=d["timestamp"], purpose=d["purpose"],
                input_tokens=d["input_tokens"],
                cached_input_tokens=d["cached_input_tokens"],
                output_tokens=d["output_tokens"], tier=d["tier"],
                cost_usd=d["cost_usd"],
                running_total_usd=d["running_total_usd"],
            ))
            self.total_usd = d["running_total_usd"]
        self.warned = self.total_usd >= self.warn_usd

    def record(self, purpose: str, input_tokens: int,
               cached_input_tokens: int = 0, output_tokens: int = 0) -> LedgerEntry:
        """Cost one call, append it to the trace, enforce the budget.

        The entry is written to the trace BEFORE the hard-stop check so the
        trace always shows the call that crossed the cap.
        Raises BudgetExceededError if the new running total exceeds the cap.
        """
        cost, tier = compute_cost(input_tokens, cached_input_tokens, output_tokens)
        # Money is kept at 6-decimal precision so the in-memory total always
        # matches the trace file exactly (no float-accumulation drift).
        cost = round(cost, 6)
        new_total = round(self.total_usd + cost, 6)
        entry = LedgerEntry(
            timestamp=datetime.now(timezone.utc).isoformat(),
            purpose=purpose,
            input_tokens=input_tokens,
            cached_input_tokens=cached_input_tokens,
            output_tokens=output_tokens,
            tier=tier,
            cost_usd=cost,
            running_total_usd=new_total,
        )
        self.entries.append(entry)
        self.total_usd = new_total
        self.trace_path.parent.mkdir(parents=True, exist_ok=True)
        with self.trace_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry.to_dict()) + "\n")

        if not self.warned and self.total_usd >= self.warn_usd:
            self.warned = True
            print(f"⚠️  BUDGET WARNING: total spend ${self.total_usd:.4f} "
                  f"has reached the ${self.warn_usd:.2f} warn level "
                  f"(hard cap ${self.cap_usd:.2f}).", file=sys.stderr)
        if self.total_usd > self.cap_usd:
            raise BudgetExceededError(
                f"Hard cap exceeded: total spend ${self.total_usd:.4f} > "
                f"${self.cap_usd:.2f} cap. Call '{purpose}' was logged to the "
                f"trace before stopping. No further Ember calls allowed.")
        return entry

    def summary(self) -> str:
        n = len(self.entries)
        total_in = sum(e.input_tokens for e in self.entries)
        total_cached = sum(e.cached_input_tokens for e in self.entries)
        total_out = sum(e.output_tokens for e in self.entries)
        return (
            f"Ember spend summary\n"
            f"  Calls logged:      {n}\n"
            f"  Input tokens:      {total_in:,} ({total_cached:,} cached)\n"
            f"  Output tokens:     {total_out:,}\n"
            f"  Total spend:       ${self.total_usd:.4f}\n"
            f"  Hard cap:          ${self.cap_usd:.2f}\n"
            f"  Remaining:         ${self.cap_usd - self.total_usd:.4f}\n"
            f"  Status:            {'OVER CAP' if self.total_usd > self.cap_usd else 'within budget'}"
        )


def _cli(argv: list[str]) -> int:
    if len(argv) != 2:
        print("Usage: python -m src.cost_counter <trace.jsonl>", file=sys.stderr)
        return 2
    ledger = CostLedger(argv[1])
    print(ledger.summary())
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli(sys.argv))
