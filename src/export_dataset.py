"""Dataset exporter — build src/dataset.json from the real Gmail inbox.

The live pipeline (src/run_mac.py) consumes message records in the
`Message` shape (src/triage.py). This exporter produces them from the
Gmail CLI:

    /opt/hatch/bin/hatch_gws_cli gmail +triage --query '<q>' --max <n> \
        --format json

The CLI's +triage view returns id / from / subject / snippet / date /
message_sent_at — but NO labels and NO read state. Both are derived from
*which query* returned the message:

  Query A  'newer_than:180d'            -> the base slice (last 180 days)
  Query B  'in:spam'                    -> these messages get labels ["SPAM"]
                                           (the confirmed-spam rule's input)
  Query C  'is:unread newer_than:180d'  -> id set; a message whose id is in
                                           this set gets opened_count = 0,
                                           otherwise opened_count = 1
                                           (the never-opened rule's input)

Records are merged by id (dedupe): a message returned by B keeps its SPAM
label even if A also returned it. `sender` is the bare email address from
the From header (display name stripped, lowercased) — the sender-first
pass groups on it. `date` is the message_sent_at user-local date
(YYYY-MM-DD). Snippets are HTML-unescaped, stripped of invisible
preheader filler, whitespace-collapsed, and capped at 300 chars.

SCOPE HONESTY: this exports a bounded slice (default caps: 500 / 150 /
500), not the whole 128k-message inbox. Sender counts, never-opened
verdicts, and every downstream statistic describe THIS SLICE only.

If a query hits the Gmail connector's rate limit (terminal for the
attempt), fetching stops immediately; the dataset is built from whatever
succeeded and the gap is reported on stdout/stderr — never silently.

Usage:
    python3 -m src.export_dataset [--out src/dataset.json]
                                  [--cap-a 500] [--cap-b 150] [--cap-c 500]
"""

from __future__ import annotations

import argparse
import html
import json
import re
import subprocess
import sys
from email.utils import parseaddr, parsedate_to_datetime
from pathlib import Path

GMAIL_CLI = "/opt/hatch/bin/hatch_gws_cli"
SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_OUT = SCRIPT_DIR / "dataset.json"

QUERY_A = "newer_than:180d"
QUERY_B = "in:spam"
QUERY_C = "is:unread newer_than:180d"

SNIPPET_CAP = 300

# Invisible preheader filler Gmail snippets are padded with (zero-width
# joiners/non-joiners, combining grapheme joiner, word joiner, BOM).
_INVISIBLE = dict.fromkeys(
    [0x034F, 0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x00AD], None)
_WS = re.compile(r"\s+")


class RateLimited(Exception):
    """The Gmail connector reported a (terminal) rate limit."""


class QueryFailed(Exception):
    """A Gmail CLI query failed for a non-rate-limit reason."""


def _clean_snippet(raw: str) -> str:
    text = html.unescape(raw or "")
    text = text.translate(_INVISIBLE)
    text = _WS.sub(" ", text).strip()
    return text[:SNIPPET_CAP]


UNKNOWN_SENDER = "unknown-sender"  # bucket for mail with no parseable From


def _sender_of(from_header: str) -> str:
    """Bare, lowercased email address from a From header.

    A message whose From header is missing/unparseable (observed in the
    real inbox: a SPAM message with no From at all) lands in the
    UNKNOWN_SENDER bucket instead of carrying an empty sender — the
    sender-first pass groups on this field, and an empty key would be
    invisible in reports and filter plans.
    """
    _name, addr = parseaddr(from_header or "")
    addr = addr.strip().lower()
    if "@" in addr:
        return addr
    # Fallback: last angle-bracketed or bare token containing '@'.
    m = re.search(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", from_header or "")
    return m.group(0).lower() if m else UNKNOWN_SENDER


def _date_of(record: dict) -> str:
    """YYYY-MM-DD from message_sent_at.user_local, else the RFC date."""
    sent = record.get("message_sent_at") or {}
    user_local = sent.get("user_local") or ""
    if len(user_local) >= 10:
        return user_local[:10]
    try:
        dt = parsedate_to_datetime(record.get("date", ""))
    except (TypeError, ValueError):
        return ""
    return dt.date().isoformat() if dt else ""


def _run_query(query: str, cap: int) -> list[dict]:
    """Run one Gmail CLI +triage query; return its raw message records."""
    proc = subprocess.run(
        [GMAIL_CLI, "gmail", "+triage", "--query", query,
         "--max", str(cap), "--format", "json"],
        capture_output=True, text=True, timeout=600)
    blob = f"{proc.stdout}\n{proc.stderr}"
    if "connector_rate_limited" in blob or "rate_limited" in blob:
        raise RateLimited(query)
    if proc.returncode != 0:
        raise QueryFailed(f"{query!r} exited {proc.returncode}: "
                          f"{proc.stderr.strip()[:300]}")
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as e:
        raise QueryFailed(f"{query!r}: unparseable CLI output: {e}") from e
    return data.get("messages", [])


def build_dataset(cap_a: int, cap_b: int, cap_c: int) -> tuple[dict, dict]:
    """Fetch + merge the three queries. Returns (dataset, fetch_report).

    fetch_report records per-query counts and any gap (rate limit /
    failure) so the caller can report it honestly.
    """
    report: dict = {"queries": {}, "gaps": []}
    raw: dict[str, list[dict]] = {}
    plan = [("A", QUERY_A, cap_a), ("B", QUERY_B, cap_b), ("C", QUERY_C, cap_c)]
    for name, query, cap in plan:
        try:
            records = _run_query(query, cap)
        except RateLimited:
            report["gaps"].append(
                f"Query {name} ({query!r}) hit connector_rate_limited "
                f"(terminal) — fetching stopped; dataset built from the "
                f"queries that succeeded.")
            break
        except QueryFailed as e:
            report["gaps"].append(f"Query {name} failed: {e}")
            break
        raw[name] = records
        report["queries"][name] = len(records)

    unread_ids = {r["id"] for r in raw.get("C", []) if r.get("id")}
    spam_ids = {r["id"] for r in raw.get("B", []) if r.get("id")}

    merged: dict[str, dict] = {}
    # Base slice first, then spam-only records not present in the slice.
    for source in ("A", "B"):
        for r in raw.get(source, []):
            mid = r.get("id")
            if not mid or mid in merged:
                continue
            merged[mid] = {
                "id": mid,
                "sender": _sender_of(r.get("from", "")),
                "subject": (r.get("subject") or "").strip(),
                "snippet": _clean_snippet(r.get("snippet", "")),
                "date": _date_of(r),
                "labels": ["SPAM"] if mid in spam_ids else [],
                "opened_count": 0 if mid in unread_ids else 1,
            }
    # A record in both A and B: keep the SPAM label (merge rule).
    for mid in spam_ids & merged.keys():
        if "SPAM" not in merged[mid]["labels"]:
            merged[mid]["labels"] = ["SPAM"]

    messages = sorted(merged.values(),
                      key=lambda m: (m["date"], m["id"]), reverse=True)
    report["merged_messages"] = len(messages)
    report["unknown_sender_messages"] = sum(
        1 for m in messages if m["sender"] == UNKNOWN_SENDER)
    report["spam_messages"] = sum(
        1 for m in messages if "SPAM" in m["labels"])
    report["unread_messages"] = sum(
        1 for m in messages if m["opened_count"] == 0)
    return {"messages": messages}, report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Export a bounded slice of the real Gmail inbox to "
                    "the pipeline's dataset.json format.")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT,
                        help=f"dataset JSON to write (default: {DEFAULT_OUT})")
    parser.add_argument("--cap-a", type=int, default=500,
                        help="max messages for the base slice "
                             f"({QUERY_A!r}, default 500)")
    parser.add_argument("--cap-b", type=int, default=150,
                        help=f"max messages for the spam query "
                             f"({QUERY_B!r}, default 150)")
    parser.add_argument("--cap-c", type=int, default=500,
                        help="max messages for the unread query "
                             f"({QUERY_C!r}, default 500)")
    args = parser.parse_args(argv)

    dataset, report = build_dataset(args.cap_a, args.cap_b, args.cap_c)
    args.out.write_text(json.dumps(dataset, indent=2) + "\n",
                        encoding="utf-8")

    for name, count in report["queries"].items():
        print(f"Query {name}: {count} message(s) returned")
    print(f"Merged dataset: {report['merged_messages']} unique message(s) "
          f"({report['spam_messages']} SPAM-labeled, "
          f"{report['unread_messages']} unread, "
          f"{report['unknown_sender_messages']} with no parseable From) "
          f"-> {args.out}")
    for gap in report["gaps"]:
        print(f"⚠ GAP: {gap}", file=sys.stderr)
    if "A" not in report["queries"]:
        print("⚠ The base slice (Query A) did not succeed — the dataset "
              "contains only spam-query records.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
