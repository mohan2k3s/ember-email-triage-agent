"""Gmail execution layer — thin adapter over the PROVEN scripts in
~/workspace/email-clearing/ (built and used daily, Nov 18–20, 2026).

This layer is the ONLY part of the agent allowed to change the mailbox, and
it runs ONLY after a human has approved an approval group from triage.py.
Every function defaults to dry_run=True: it reports what WOULD happen and
touches nothing.

What the existing scripts actually do (read from source, Nov 23, 2026):

* ``list_ids.py`` — import-safe (work is under ``__main__``).
  ``list_all(q) -> list[str]``: pages ``gmail users messages list``
  (maxResults 500, --page-all) for Gmail query ``q`` and returns all
  matching message ids.
* ``trash_sender.py`` — SCRIPT, NOT import-safe: it reads ``sys.argv[1]``
  and executes at import. Run it as a subprocess. It lists all ids for
  ``from:<addr>`` via list_all, then batchModifies in chunks of 500:
  addLabelIds=["TRASH"], removeLabelIds=["INBOX", "UNREAD"].
* ``count_candidates.py`` — SCRIPT, NOT import-safe (runs at import): for a
  hardcoded candidate sender list, prints ``count<TAB>address`` for
  ``in:inbox from:<addr>``, then a sorted summary. The counting logic is
  reproduced in ``count_candidates()`` below using list_all.
* ``sample_senders.py`` — SCRIPT, NOT import-safe (runs at import): samples
  senders across inbox slices (date ranges + categories) via
  ``gmail +triage`` and prints a frequency table of sender addresses.
  Its ``triage(q, maxn=50)`` helper is reproduced in ``sample_messages()``
  below; the full sweep is run as a subprocess via ``run_sample_senders()``.

All Gmail access goes through the connected CLI:
``/opt/hatch/bin/hatch_gws_cli gmail ...``
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

EMAIL_CLEARING_DIR = Path.home() / "workspace" / "email-clearing"
GWS_CLI = "/opt/hatch/bin/hatch_gws_cli"

if str(EMAIL_CLEARING_DIR) not in sys.path:
    sys.path.insert(0, str(EMAIL_CLEARING_DIR))


def _list_all(query: str) -> list[str]:
    """Lazy import of the one import-safe helper (list_ids.list_all)."""
    from list_ids import list_all  # ~/workspace/email-clearing/list_ids.py
    return list_all(query)


def list_candidate_ids(query: str) -> list[str]:
    """Return all message ids matching a Gmail query (read-only)."""
    return _list_all(query)


def count_candidates(addresses: list[str]) -> dict[str, int]:
    """Inbox message count per sender address (read-only).

    Same counting method as count_candidates.py: ``in:inbox from:<addr>``.
    """
    return {a: len(_list_all(f"in:inbox from:{a}")) for a in addresses}


def sample_messages(query: str, max_n: int = 50) -> list[dict]:
    """Sample messages for a query via ``gmail +triage`` (read-only).

    Same helper logic as sample_senders.py's ``triage()``: returns the
    'messages' list (each with from/subject/snippet/date fields).
    """
    out = subprocess.run(
        [GWS_CLI, "gmail", "+triage", "--query", query,
         "--max", str(max_n), "--format", "json"],
        capture_output=True, text=True)
    try:
        return json.loads(out.stdout).get("messages", [])
    except (json.JSONDecodeError, AttributeError):
        return []


def run_sample_senders(dry_run: bool = True) -> dict:
    """Run the full sender-sampling sweep (sample_senders.py) as a script.

    dry_run=True (default): return the command that WOULD run, run nothing.
    """
    cmd = [sys.executable, str(EMAIL_CLEARING_DIR / "sample_senders.py")]
    if dry_run:
        return {"dry_run": True, "would_run": " ".join(cmd)}
    out = subprocess.run(cmd, capture_output=True, text=True)
    return {"dry_run": False, "returncode": out.returncode,
            "stdout_tail": out.stdout[-2000:]}


def trash_sender(address: str, dry_run: bool = True) -> dict:
    """Trash ALL mail from one sender — the Bulk-clear execution action.

    Wraps trash_sender.py (run as a subprocess; it is not import-safe).
    dry_run=True (default): counts the affected messages (read-only) and
    reports the plan. NOTHING is trashed. Only call with dry_run=False for
    a sender whose Bulk-clear group a human has explicitly approved.
    """
    if dry_run:
        ids = _list_all(f"from:{address}")
        return {"dry_run": True, "sender": address,
                "would_trash": len(ids),
                "note": "Dry run — nothing was trashed. Execution requires "
                        "human approval and dry_run=False."}
    cmd = [sys.executable, str(EMAIL_CLEARING_DIR / "trash_sender.py"), address]
    out = subprocess.run(cmd, capture_output=True, text=True)
    return {"dry_run": False, "sender": address,
            "returncode": out.returncode,
            "stdout_tail": out.stdout[-2000:],
            "stderr_tail": out.stderr[-500:]}


# --- Gmail filters (users.settings.filters) --------------------------------
#
# Configured Nov 25, 2026 from the setup guide the user shared
# (ai_agent_gmail_filter_setup.md), against the connected Gmail CLI:
#   * Endpoint: users.settings.filters.create — the CLI exposes it, and a
#     read-only filters list the same day confirmed the connection's
#     permissions cover filter access (no re-consent needed).
#   * Payload: {"criteria": {"from": <sender>},
#               "action": {"addLabelIds": ["TRASH"]}} — TRASH is what
#     Gmail's UI shows as "Delete it"; matching mail goes to Trash and
#     Google purges it after 30 days.
#   * Filters apply to NEW incoming mail only. The existing backlog is
#     trash_sender's job — and execute_approved (src/triage.py) always
#     creates + verifies the filter BEFORE trashing a sender's backlog.
#   * CONNECTOR STATE (Nov 25, 2026): filters LIST works live, but the
#     connector currently refuses filter create/edit/delete ("temporarily
#     unavailable" — a connector-side policy, not a scope problem). When
#     that lifts, this wiring runs unchanged; until then create returns
#     unverified and execute_approved safely skips that sender's trash.


def list_filters() -> list[dict]:
    """All Gmail filters on the account (read-only)."""
    out = subprocess.run(
        [GWS_CLI, "gmail", "users", "settings", "filters", "list",
         "--params", json.dumps({"userId": "me"}), "--format", "json"],
        capture_output=True, text=True)
    try:
        return json.loads(out.stdout).get("filter", [])
    except (json.JSONDecodeError, AttributeError):
        return []


def find_delete_filter(address: str) -> dict | None:
    """The existing auto-delete filter for a sender, if one is already
    there: criteria.from matches the address (case-insensitive) and the
    action adds the TRASH label."""
    target = address.strip().lower()
    for f in list_filters():
        crit_from = str(f.get("criteria", {}).get("from", "")
                        ).strip().lower()
        labels = f.get("action", {}).get("addLabelIds", [])
        if crit_from == target and "TRASH" in labels:
            return f
    return None


def delete_filter_payload(address: str) -> dict:
    """The users.settings.filters.create body for 'auto-delete all future
    mail from this sender' (the setup guide's Step 3 payload)."""
    return {"criteria": {"from": address},
            "action": {"addLabelIds": ["TRASH"]}}


def create_delete_filter(address: str, dry_run: bool = True) -> dict:
    """Create one sender's auto-delete filter, then VERIFY it exists.

    dry_run=True (default): return the payload that WOULD be sent; touch
    nothing. Real mode calls users.settings.filters.create and then
    re-lists the account's filters — the create only counts as verified
    when the filter is actually there afterwards (the guide's Step 4
    end-to-end check, done through the API instead of the settings UI).
    """
    payload = delete_filter_payload(address)
    if dry_run:
        return {"dry_run": True, "sender": address, "payload": payload,
                "note": "Dry run — no filter was created."}
    out = subprocess.run(
        [GWS_CLI, "gmail", "users", "settings", "filters", "create",
         "--params", json.dumps({"userId": "me"}),
         "--json", json.dumps(payload), "--format", "json"],
        capture_output=True, text=True)
    created: dict = {}
    try:
        created = json.loads(out.stdout)
    except json.JSONDecodeError:
        pass
    found = find_delete_filter(address)
    return {"dry_run": False, "sender": address,
            "filter_id": created.get("id") or (found or {}).get("id"),
            "verified": found is not None,
            "returncode": out.returncode,
            "stderr_tail": out.stderr[-500:]}
