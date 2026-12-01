"""Weighted phishing risk scoring — the deterministic signal layer.

Implements the checks from the user's "Comprehensive Phishing & Spam
Detection Specification" (v1.0, shared Nov 25, 2026) that this product
did not already cover, as a $0 scoring pass in front of the Ember
phishing judgment. The spec's architecture is weighted scoring instead
of binary pass/fail; its tier actions are mapped onto THIS product's
safety model, which differs in one deliberate way:

  * spec "Clean 0-30"        -> not a candidate by score (the existing
                                pre-filter triggers still apply);
  * spec "Suspicious 31-69"  -> phishing candidate: Ember judges it;
  * spec "High-confidence 70+" -> high-risk candidate, flagged in the
                                results — but NEVER auto-trashed. The
                                product rule (user-set) is that
                                Suspicious/Dangerous mail lands in the
                                Protect group for a human decision. The
                                spec's auto-trash tier is NOT adopted.
  * spec "Blocklist enrichment" -> sender domains + URLs of
                                Ember-confirmed Dangerous mail are
                                extracted as IOCs into the results; the
                                domains feed an optional blocklist.json
                                that future runs score against (+50 and
                                automatic candidacy). Enrichment affects
                                scoring only, never deletion.

What was already covered before this module (not re-implemented):
brand/domain mismatch (rules.brand_mismatch), the Layer-4 linguistic
categories (the rulebook's phishing_signals + the Ember prompt), and
Gmail-confirmed spam handling.

Data honesty: the current dataset export carries sender / subject /
snippet / labels / opened_count only. Checks that need raw headers,
HTML, or attachment inventories are IMPLEMENTED here against optional
message fields (auth_results, reply_to, return_path, links,
attachments, domain_age_days, list_unsubscribe) and simply stay dormant
until an export provides them. QR-code ("quishing") detection needs an
image pipeline and is not implemented.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# Suggested weights from the specification.
WEIGHTS = {
    "auth_failure": 30,          # spec range +25..+40 (fail/softfail)
    "reply_path_mismatch": 20,
    "bulk_header_anomaly": 15,
    "display_name_spoof": 30,
    "typosquat": 35,
    "homoglyph_punycode": 40,
    "new_domain": 25,
    "first_time_sender": 15,
    "blocklisted_domain": 50,
    "anchor_mismatch": 35,
    "url_obfuscation": 20,       # shortener or raw-IP host
    "credential_path": 30,
    "risky_attachment": 45,
    "urgency_fear": 20,
    "sensitive_request": 30,
    "generic_greeting": 15,
    "callback_phishing": 30,
    "bec_request": 35,
    "learned_pattern": 35,
}

# At/above this score a message becomes a phishing candidate by score
# alone. 31 is the spec's own Suspicious-tier floor: a single +30 signal
# (e.g. one sensitive-request phrase, no link, known sender) stays in
# the spec's Clean band and does not spend Ember tokens on its own;
# strong single signals (+35 and up) and any two-signal combination
# cross it. Existing pre-filter triggers in rules.py apply independently.
CANDIDATE_THRESHOLD = 31
# Spec's high-confidence floor; flagged in results, never auto-trashed.
HIGH_RISK_THRESHOLD = 70

_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy",
               "cutt.ly", "is.gd", "buff.ly", "shorturl.at", "ow.ly"}
_RISKY_EXTENSIONS = {".exe", ".scr", ".bat", ".ps1", ".docm", ".xlsm",
                     ".iso", ".img", ".html", ".htm", ".zip", ".7z"}
_FREE_WEBMAIL = {"gmail.com", "outlook.com", "yahoo.com", "hotmail.com",
                 "aol.com", "proton.me", "protonmail.com"}
_GENERIC_GREETINGS = ("dear valued customer", "dear customer",
                      "dear user", "dear account holder",
                      "dear paypal user", "dear customer,")

_URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+")
_IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_PHONE_RE = re.compile(
    r"(?:\+?1[-.\s]?)?(?:\(?\d{3}\)?[-.\s])\d{3}[-.\s]\d{4}\b")
_CALLBACK_TERMS = ("invoice", "renewal", "renewed", "charge", "charged",
                   "subscription", "cancel", "refund", "order id",
                   "transaction id", "support team", "help desk",
                   "helpdesk", "customer care", "billing department")
_BEC_PHRASES = ("wire transfer", "bank account has changed",
                "updated bank details", "new bank details",
                "change of bank", "new payment instructions",
                "updated payment instructions", "payroll update",
                "direct deposit form", "routing number")


@dataclass
class RiskSignal:
    name: str
    weight: int
    detail: str


@dataclass
class RiskAssessment:
    score: int = 0
    signals: list[RiskSignal] = field(default_factory=list)

    @property
    def tier(self) -> str:
        if self.score >= HIGH_RISK_THRESHOLD:
            return "high"
        if self.score >= 31:
            return "suspicious"
        return "low"

    def describe(self) -> str:
        """One line for the Ember prompt / results: 'name (+w): detail'."""
        return "; ".join(f"{s.name} (+{s.weight}): {s.detail}"
                         for s in self.signals)


def levenshtein(a: str, b: str) -> int:
    """Classic edit distance (stdlib DP, domains are short)."""
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1,
                           prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def extract_urls(text: str) -> list[str]:
    return _URL_RE.findall(text or "")


def _url_host(url: str) -> str:
    host = url.split("://", 1)[-1].split("/", 1)[0].split("?", 1)[0]
    return host.split(":", 1)[0].lower().strip(".")


def _display_name(sender: str) -> str:
    s = (sender or "").strip()
    if "<" in s:
        return s.split("<", 1)[0].strip().strip('"').lower()
    return ""


def _address(sender: str) -> str:
    s = (sender or "").strip()
    if "<" in s and ">" in s:
        s = s.split("<", 1)[1].split(">", 1)[0]
    return s.strip().lower()


def _domain_of(address_or_sender: str) -> str:
    addr = _address(address_or_sender)
    return addr.rsplit("@", 1)[1].strip(".") if "@" in addr else ""


def sender_history(messages) -> dict[str, tuple[int, int]]:
    """{sender address: (message count, total opened)} over one mailbox —
    the history the first-time-sender check cross-references."""
    hist: dict[str, tuple[int, int]] = {}
    for m in messages:
        addr = _address(m.sender)
        count, opened = hist.get(addr, (0, 0))
        hist[addr] = (count + 1, opened + (m.opened_count or 0))
    return hist


def score_message(m, rulebook, history: dict | None = None,
                  blocklist: set | frozenset | None = None,
                  weight_mult: dict | None = None,
                  learned_phrases=None) -> RiskAssessment:
    """Score one message with every check its data supports.

    `m` is a Message-like object (sender/subject/snippet required;
    auth_results, reply_to, return_path, links, attachments,
    domain_age_days, list_unsubscribe optional and dormant when absent).
    `rulebook` supplies the brand hints and Layer-4 signal categories.
    `weight_mult` / `learned_phrases` come from the self-learning store
    (src/learn.py): multipliers retune signal weights within bounds the
    learner enforces, and a learned phrase match fires the
    `learned_pattern` signal. The phrase itself is never put in the
    signal detail — detection internals stay confidential.
    """
    from .rules import brand_in_text, matched_signals  # local: rules
    # never imports risk at module level, so this cannot cycle.

    out: list[RiskSignal] = []

    def fire(name: str, detail: str) -> None:
        out.append(RiskSignal(name, WEIGHTS[name], detail))

    sender = m.sender or ""
    address = _address(sender)
    domain = _domain_of(sender)
    display = _display_name(sender)
    text = f"{sender} {m.subject} {m.snippet}".lower()
    _, categories = matched_signals(m, rulebook)
    hints = rulebook.brand_domain_hints or []
    legit_domains = {d.lower() for h in hints
                     for d in h.get("legit_domains", [])}

    # --- Layer 1: authentication & headers (dormant without headers) --
    auth = (getattr(m, "auth_results", None) or "").lower()
    if auth:
        fails = [p for p in ("spf=fail", "dkim=fail", "dmarc=fail",
                             "spf=softfail", "dkim=softfail",
                             "dmarc=softfail") if p in auth]
        if fails:
            fire("auth_failure",
                 f"Authentication-Results shows {', '.join(fails)}.")
    for field_name in ("reply_to", "return_path"):
        other = getattr(m, field_name, None)
        if other:
            other_domain = _domain_of(other)
            if other_domain and domain and other_domain != domain:
                note = (" routes to a free webmail domain"
                        if other_domain in _FREE_WEBMAIL else "")
                fire("reply_path_mismatch",
                     f"{field_name} domain {other_domain} differs from "
                     f"the From domain {domain}{note}.")
                break
    if getattr(m, "list_unsubscribe", None) and (
            "urgency" in categories or "credential_request" in categories):
        fire("bulk_header_anomaly",
             "Bulk-mail headers on a message posing as an urgent or "
             "account message.")

    # --- Layer 2: sender & domain identity ----------------------------
    for hint in hints:
        brand = (hint.get("brand") or "").lower()
        if not brand:
            continue
        brand_legit = {d.lower() for d in hint.get("legit_domains", [])}
        if brand_in_text(display, brand) and domain not in brand_legit:
            fire("display_name_spoof",
                 f"Display name claims '{hint['brand']}' but the sender "
                 f"domain is {domain or 'unknown'}.")
            break
    if domain:
        if any(ord(ch) > 127 for ch in domain) or \
                any(label.startswith("xn--")
                    for label in domain.split(".")):
            fire("homoglyph_punycode",
                 f"Sender domain {domain} uses lookalike or punycode "
                 "characters.")
        for legit in legit_domains:
            if domain == legit:
                continue
            dist = levenshtein(domain, legit)
            if 1 <= dist <= 2:
                fire("typosquat",
                     f"Sender domain {domain} is {dist} edit(s) from the "
                     f"real {legit}.")
                break
        age = getattr(m, "domain_age_days", None)
        if age is not None and age < 90:
            fire("new_domain",
                 f"Sending domain was registered {age} days ago.")
        if blocklist and domain in blocklist:
            fire("blocklisted_domain",
                 f"Sender domain {domain} is on the blocklist from an "
                 "earlier confirmed scam.")
    if history is not None:
        count, opened = history.get(address, (0, 0))
        risky = bool({"credential_request", "payment_request",
                      "urgency"} & set(categories))
        if count <= 2 and opened == 0 and risky:
            fire("first_time_sender",
                 "No history with this sender, and the message makes an "
                 "urgent or sensitive request.")

    # --- Layer 3: links & attachments ---------------------------------
    urls = extract_urls(f"{m.subject} {m.snippet}")
    for url in urls:
        host = _url_host(url)
        if host in _SHORTENERS:
            fire("url_obfuscation",
                 f"Link hides its destination behind {host}.")
            break
        if _IPV4_RE.match(host):
            fire("url_obfuscation",
                 f"Link points at a raw IP address ({host}).")
            break
    for url in urls:
        low = url.lower()
        path = low.split("://", 1)[-1].split("?", 1)[0]
        query = low.split("?", 1)[1] if "?" in low else ""
        if ("/wp-content/" in path or "/wp-admin/" in path) and (
                "login" in path or "signin" in path or "verify" in path):
            fire("credential_path",
                 "Link uses a compromised-site login path signature.")
            break
        if "%40" in query or re.search(r"[a-z0-9._%+-]+@[a-z0-9.-]+",
                                       query):
            fire("credential_path",
                 "Link carries an email address in its parameters — a "
                 "fake-login pre-fill trick.")
            break
    for anchor, href in getattr(m, "links", None) or []:
        shown = _URL_RE.search(anchor or "")
        if shown:
            shown_host = _url_host(shown.group(0))
            href_host = _url_host(href or "")
            if shown_host and href_host and shown_host != href_host:
                fire("anchor_mismatch",
                     f"Link text shows {shown_host} but really goes to "
                     f"{href_host}.")
                break
    for name in getattr(m, "attachments", None) or []:
        low = str(name).lower()
        ext = "." + low.rsplit(".", 1)[1] if "." in low else ""
        if ext in _RISKY_EXTENSIONS:
            fire("risky_attachment",
                 f"Attachment '{name}' is a high-risk file type ({ext}).")
            break

    # --- Layer 4: linguistic & behavioral (rulebook categories) -------
    if "urgency" in categories:
        fire("urgency_fear",
             "Manufactured urgency or fear (deadlines, suspension "
             "threats, expiring rewards).")
    if "credential_request" in categories or \
            "payment_request" in categories:
        fire("sensitive_request",
             "Asks for passwords, codes, payment or account details.")
    if any(g in text for g in _GENERIC_GREETINGS) and (
            categories or any(
                brand_in_text(text, (h.get("brand") or "").lower())
                for h in hints if h.get("brand"))):
        fire("generic_greeting",
             "Generic greeting paired with an account or brand claim.")

    # --- Documented lures added Nov 25, 2026 (technique research) -----
    # Callback phishing (FTC/Canary pattern): a fake invoice or renewal
    # with NO link — just a charge you don't recognize and a phone
    # number to "call to cancel". The call is the hook (the fake agent
    # talks the victim into remote-access software or card details).
    if _PHONE_RE.search(text) and any(t in text for t in _CALLBACK_TERMS):
        fire("callback_phishing",
             "Urges a phone call about a charge, invoice or renewal — "
             "the classic callback scam shape (fake Norton/McAfee/"
             "Geek Squad style). Real companies don't make you call to "
             "cancel a charge you never made.")
    # Business email compromise: money-movement instructions (wire /
    # bank-detail changes / payroll diversions) — the highest-loss
    # phishing category in the FBI/Avanan reporting, usually with no
    # link and no attachment for filters to catch.
    bec_hit = next((p for p in _BEC_PHRASES if p in text), None)
    if bec_hit:
        fire("bec_request",
             f"Money-movement instruction ('{bec_hit}') — the business "
             "email compromise pattern behind the largest phishing "
             "losses.")

    # --- Self-learned patterns (src/learn.py) --------------------------
    if learned_phrases and any(p in text for p in learned_phrases):
        fire("learned_pattern",
             "Matches a pattern the agent learned from mail the user "
             "confirmed as a scam or spam.")

    if weight_mult:
        for s in out:
            mult = weight_mult.get(s.name)
            if mult:
                s.weight = max(5, round(s.weight * mult))
    return RiskAssessment(score=sum(s.weight for s in out), signals=out)


def extract_iocs(messages_by_id: dict, dangerous_ids) -> dict:
    """Indicators of compromise from Ember-confirmed Dangerous mail:
    sender domains and URLs, for the results + blocklist enrichment."""
    domains: set[str] = set()
    urls: set[str] = set()
    for mid in dangerous_ids:
        m = messages_by_id.get(mid)
        if m is None:
            continue
        domain = _domain_of(m.sender)
        if domain:
            domains.add(domain)
        urls.update(extract_urls(f"{m.subject} {m.snippet}"))
    return {"domains": sorted(domains), "urls": sorted(urls)}
