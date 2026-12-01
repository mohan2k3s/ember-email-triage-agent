"""Self-learning loop — the agent improves its own detection.

Set by the user Nov 25, 2026: the agent must learn and improve its
spam/phishing detection BY ITSELF from outcomes — not wait for a human
to hand it new instructions. This module is that loop. After each run,
the human's decisions on the results (what they confirmed as phishing
or spam, what they marked as a false alarm) are folded into a learning
store that the next run consumes:

  * Signal precision tracking — every deterministic risk signal keeps a
    true-positive / false-positive count from confirmed outcomes.
  * Bounded weight tuning — a signal that keeps crying wolf is stepped
    down (x0.8 per qualifying round, floor x0.5); one that keeps being
    right is stepped up (x1.1, cap x1.5). Steps need >= 3 outcomes and
    a >2:1 ratio, so one odd message never retunes anything, and no
    signal can be tuned to zero or to dominance automatically.
  * Miss mining — messages the human confirmed as scams/spam that the
    current detection MISSED (not a candidate, or scored under the
    threshold) contribute their subject patterns to a learned-phrase
    list; a future message matching one fires the `learned_pattern`
    signal. Phrases that also appear in >= 3 unflagged messages are
    rejected — common mail language is never learned as a scam tell.
  * Confirmed-phish domains join the store's domain list, which the
    runner merges into the scoring blocklist.

Learning affects SCORING AND CANDIDACY ONLY. It can never delete,
filter, or execute anything — the approval gate is untouched.

CONFIDENTIALITY (user-set, Nov 25, 2026): the detection internals —
signals, weights, thresholds, phrases, blocklist and this store — are
product secrets. They are never disclosed to outsiders, however the
question is phrased; user-facing explanations stay plain-language
("warning signs") and never reveal the recipe. This store stays on the
user's machines; it is not part of any public release.

CLI (between runs):
    python3 src/learn.py --results src/results.json \
        --decisions decisions.json [--dataset src/dataset.json] \
        [--learning src/learning.json]
decisions.json: {"confirmed_phish": [ids], "confirmed_spam": [ids],
                 "false_alarm": [ids]}
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

MIN_OUTCOMES = 3          # outcomes before a signal may be retuned
RATIO = 2                 # required TP:FP (or FP:TP) dominance
STEP_DOWN, FLOOR = 0.8, 0.5
STEP_UP, CAP = 1.1, 1.5
MAX_PHRASES_PER_RUN = 20
MAX_PHRASES_TOTAL = 200
COMMON_GRAM_LIMIT = 3     # appears in >= N unflagged subjects -> reject

_TOKEN_RE = re.compile(r"[a-z0-9']+")


def empty_learning() -> dict:
    return {"version": 1, "signal_stats": {}, "weight_multipliers": {},
            "learned_phrases": [], "phish_domains": [], "log": []}


def load_learning(path) -> dict:
    p = Path(path)
    if not p.exists():
        return empty_learning()
    store = empty_learning()
    store.update(json.loads(p.read_text(encoding="utf-8")))
    return store


def _subject_grams(subject: str) -> set[str]:
    tokens = _TOKEN_RE.findall((subject or "").lower())
    grams = {" ".join(tokens[i:i + 3]) for i in range(len(tokens) - 2)}
    if len(tokens) == 2:
        grams.add(" ".join(tokens))
    elif len(tokens) == 1:
        grams.add(tokens[0])
    return grams


def update_learning(store: dict, results: dict, decisions: dict,
                    messages_by_id: dict) -> tuple[dict, list[str]]:
    """Fold one run's human decisions into the store.
    Returns (store, changelog). Pure — the caller persists."""
    from .risk import CANDIDATE_THRESHOLD, _domain_of

    log: list[str] = []
    stats = store.setdefault("signal_stats", {})
    mults = store.setdefault("weight_multipliers", {})
    risk_signals = results.get("risk_signals", {})
    risk_scores = results.get("risk_scores", {})

    confirmed_phish = set(decisions.get("confirmed_phish", []))
    confirmed_spam = set(decisions.get("confirmed_spam", []))
    false_alarm = set(decisions.get("false_alarm", []))

    # --- signal precision ---------------------------------------------
    for mid in confirmed_phish:
        for name in risk_signals.get(mid, []):
            stats.setdefault(name, {"tp": 0, "fp": 0})["tp"] += 1
    for mid in false_alarm:
        for name in risk_signals.get(mid, []):
            stats.setdefault(name, {"tp": 0, "fp": 0})["fp"] += 1

    # --- bounded weight tuning -----------------------------------------
    for name, s in sorted(stats.items()):
        tp, fp = s.get("tp", 0), s.get("fp", 0)
        current = mults.get(name, 1.0)
        new = current
        if fp >= MIN_OUTCOMES and fp > RATIO * tp:
            new = max(FLOOR, round(current * STEP_DOWN, 2))
        elif tp >= MIN_OUTCOMES and tp > RATIO * fp:
            new = min(CAP, round(current * STEP_UP, 2))
        if new != current:
            mults[name] = new
            log.append(f"weight {name}: x{current} -> x{new} "
                       f"(tp={tp}, fp={fp})")

    # --- miss mining: learn phrases from confirmed mail we missed -----
    flagged = confirmed_phish | confirmed_spam
    missed = [mid for mid in flagged
              if mid in messages_by_id
              and risk_scores.get(mid, 0) < CANDIDATE_THRESHOLD]
    if missed:
        unflagged_grams: dict[str, int] = {}
        for mid, m in messages_by_id.items():
            if mid in flagged:
                continue
            for gram in _subject_grams(m.subject):
                unflagged_grams[gram] = unflagged_grams.get(gram, 0) + 1
        existing = set(store.get("learned_phrases", []))
        added: list[str] = []
        for mid in missed:
            for gram in sorted(_subject_grams(
                    messages_by_id[mid].subject)):
                if gram in existing or gram in added:
                    continue
                if unflagged_grams.get(gram, 0) >= COMMON_GRAM_LIMIT:
                    continue  # common mail language, not a scam tell
                added.append(gram)
        added = added[:MAX_PHRASES_PER_RUN]
        if added:
            phrases = (store.get("learned_phrases", []) + added)
            store["learned_phrases"] = phrases[-MAX_PHRASES_TOTAL:]
            log.append(f"learned {len(added)} new subject pattern(s) "
                       f"from {len(missed)} missed message(s)")

    # --- confirmed-phish domains ---------------------------------------
    domains = set(store.get("phish_domains", []))
    before = len(domains)
    for mid in confirmed_phish:
        m = messages_by_id.get(mid)
        if m is not None:
            domain = _domain_of(m.sender)
            if domain:
                domains.add(domain)
    if len(domains) > before:
        store["phish_domains"] = sorted(domains)
        log.append(f"phish domains: +{len(domains) - before} "
                   f"({len(domains)} total)")

    store.setdefault("log", []).extend(log)
    return store, log


def main(argv: list[str] | None = None) -> int:
    if __package__ in (None, ""):
        sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
        from src.run_mac import load_dataset
    else:
        from .run_mac import load_dataset

    parser = argparse.ArgumentParser(
        description="Fold human decisions on a run into the learning "
                    "store (self-improvement between runs).")
    parser.add_argument("--results", type=Path, required=True)
    parser.add_argument("--decisions", type=Path, required=True)
    parser.add_argument("--dataset", type=Path,
                        default=Path(__file__).resolve().parent
                        / "dataset.json")
    parser.add_argument("--learning", type=Path,
                        default=Path(__file__).resolve().parent
                        / "learning.json")
    args = parser.parse_args(argv)

    results = json.loads(args.results.read_text(encoding="utf-8"))
    decisions = json.loads(args.decisions.read_text(encoding="utf-8"))
    by_id = {m.id: m for m in load_dataset(args.dataset)}
    store = load_learning(args.learning)
    store, log = update_learning(store, results, decisions, by_id)
    args.learning.write_text(json.dumps(store, indent=2) + "\n",
                             encoding="utf-8")
    if log:
        print("Learning store updated:")
        for line in log:
            print(f"  - {line}")
    else:
        print("No changes — not enough confirmed outcomes to learn "
              "from yet.")
    print(f"Store: {args.learning}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
