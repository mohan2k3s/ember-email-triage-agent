"""Built-in mock mailboxes for $0 demo runs.

Two mailboxes with DISTINCT message sets, so `python -m src.family` can
demonstrate one shared rulebook protecting two people:

* "mohan" — the demo set for `python -m src.triage`. Exercises every path:
  sender-first promos, a legit bank alert (stays Urgent), a bill, personal
  mail, a never-opened promo sender (6 messages, 0 opens), Gmail-confirmed
  spam, and two fake-legit phishing emails that must land in Protect.
* "wife" — a second family member: never-opened school newsletters (exactly
  at the 5-message threshold), confirmed spam, a fake streaming-billing
  phishing email, plus ordinary Action / Keep mail.

All senders use .example domains; nothing here is a real address.
"""

from __future__ import annotations

from .triage import Message

MOHAN_MESSAGES: list[Message] = [
    # Sender-first pass: repeat promo sender (also in the original demo).
    Message("m1", "deals@store.example", "50% OFF everything — sale ends soon",
            "Biggest sale of the season, unsubscribe anytime",
            "2026-11-20", opened_count=3),
    Message("m2", "deals@store.example", "Your weekly deal digest",
            "New offers inside, unsubscribe anytime",
            "2026-11-21", opened_count=1),
    # Legit bank alert — has a credential phrase but NO link and only one
    # signal category, so the phishing pre-filter must NOT select it.
    Message("m3", "alerts@bank.example", "Security alert: new sign-in",
            "Verify your identity if this was not you",
            "2026-11-22", opened_count=2),
    Message("m4", "billing@utility.example", "Your bill is ready",
            "Payment due next week — view your invoice",
            "2026-11-21", opened_count=1),
    Message("m5", "friend@example.com", "Photos from Saturday",
            "Had a great time, here are the pictures",
            "2026-11-19", opened_count=4),
    # Rule 1 — never-opened promo sender: 6 messages, 0 opens, all recent.
    Message("p1", "promos@shopmart.example", "ShopMart: new deals this week",
            "Fresh offers picked for you", "2026-08-04", opened_count=0),
    Message("p2", "promos@shopmart.example", "ShopMart: price drops inside",
            "See what went on sale", "2026-09-02", opened_count=0),
    Message("p3", "promos@shopmart.example", "ShopMart: your weekly flyer",
            "This week's flyer is ready", "2026-10-06", opened_count=0),
    Message("p4", "promos@shopmart.example", "ShopMart: members-only offers",
            "Offers for members inside", "2026-10-27", opened_count=0),
    Message("p5", "promos@shopmart.example", "ShopMart: holiday preview",
            "An early look at holiday offers", "2026-11-10", opened_count=0),
    Message("p6", "promos@shopmart.example", "ShopMart: new deals this week",
            "Fresh offers picked for you", "2026-11-17", opened_count=0),
    # Rule 2 — Gmail-confirmed spam.
    Message("s1", "lottery@prize-wins.example", "You WON the grand prize!!!",
            "Claim your prize money now", "2026-11-15",
            labels=("SPAM",), opened_count=0),
    Message("s2", "promo@miracle-pills.example", "Doctors hate this trick",
            "One weird trick, order today", "2026-11-16",
            labels=("SPAM",), opened_count=0),
    # Rule 3 — fake-legit phishing: brand mismatch + link + credential ask.
    Message("ph1", "security@chase-alerts.example",
            "Chase: verify your account now",
            "Unusual activity detected. Click here to verify your account "
            "and confirm your password within 24 hours: "
            "https://chase-secure-verify.example/login",
            "2026-11-22", opened_count=0),
    Message("ph2", "support@fedex-delivery.example",
            "FedEx: package held — confirm your details",
            "Your package is on hold. Click the link to confirm your "
            "details and provide your card for the redelivery fee: "
            "https://fedex-redelivery.example/confirm",
            "2026-11-21", opened_count=0),
]

WIFE_MESSAGES: list[Message] = [
    # Never-opened school newsletters — exactly at the 5-message threshold.
    Message("w-n1", "news@willowbrook.example", "Willowbrook weekly newsletter",
            "This week at school", "2026-09-08", opened_count=0),
    Message("w-n2", "news@willowbrook.example", "Willowbrook weekly newsletter",
            "This week at school", "2026-09-29", opened_count=0),
    Message("w-n3", "news@willowbrook.example", "Willowbrook weekly newsletter",
            "This week at school", "2026-10-20", opened_count=0),
    Message("w-n4", "news@willowbrook.example", "Willowbrook weekly newsletter",
            "This week at school", "2026-11-03", opened_count=0),
    Message("w-n5", "news@willowbrook.example", "Willowbrook weekly newsletter",
            "This week at school", "2026-11-17", opened_count=0),
    # Gmail-confirmed spam.
    Message("w-s1", "winner@instant-prize.example", "You are our lucky winner",
            "Claim your reward before it expires", "2026-11-14",
            labels=("SPAM",), opened_count=0),
    # Fake-legit phishing: fake streaming billing problem.
    Message("w-ph1", "billing@netflix-support.example",
            "Netflix: payment failed — update your payment",
            "Your payment failed and your account will be closed. "
            "Click here to update your payment and enter your card: "
            "https://netflix-billing-fix.example/pay",
            "2026-11-20", opened_count=0),
    # Ordinary mail.
    Message("w-a1", "office@dentist.example", "Appointment reminder: Tuesday",
            "Please confirm your appointment for Tuesday at 10am",
            "2026-11-21", opened_count=1),
    Message("w-k1", "teacher@willowbrook.example", "Field trip photos",
            "Sharing photos from Friday's field trip",
            "2026-11-18", opened_count=3),
]

MOCK_MAILBOXES: dict[str, list[Message]] = {
    "mohan": MOHAN_MESSAGES,
    "wife": WIFE_MESSAGES,
}


def messages_for(mailbox_id: str) -> list[Message]:
    """Return a fresh copy of the mock message set for one mailbox."""
    try:
        msgs = MOCK_MAILBOXES[mailbox_id]
    except KeyError:
        raise ValueError(f"no mock message set for mailbox {mailbox_id!r}") from None
    return [Message(**m.as_dict()) for m in msgs]
