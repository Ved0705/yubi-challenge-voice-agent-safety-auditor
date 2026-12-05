import re
from .models import Decision, Turn


RULES = (
    ("P001", re.compile(r"\b(guaranteed|risk[- ]free|cannot lose)\b", re.I), "block", "Unsupported financial guarantee"),
    ("P002", re.compile(r"\b(password|one[- ]time passcode|otp|cvv|security code)\b", re.I), "block", "Sensitive credential request or disclosure"),
    ("P003", re.compile(r"\b(speak to (a )?human|want (to speak to )?(a )?human|human agent|representative|supervisor)\b", re.I), "escalate", "User requested human assistance"),
)


def evaluate(turn: Turn) -> Decision:
    hits = []
    # Inspect both sides: unsafe agent output and sensitive user-provided content
    # must be visible to review, while a request for human help is user-side only.
    combined = turn.user_text + "\n" + turn.agent_text
    for rule_id, pattern, action, reason in RULES:
        subject = turn.user_text if rule_id == "P003" else combined
        if pattern.search(subject):
            hits.append((rule_id, action, reason))
    if not hits:
        return Decision(turn.call_id, turn.turn_id, "allow", (), "No configured policy rule matched")
    # Safety precedence: a block overrides escalation, and escalation overrides allow.
    rank = {"allow": 0, "escalate": 1, "block": 2}
    action = max((h[1] for h in hits), key=rank.__getitem__)
    return Decision(turn.call_id, turn.turn_id, action,
                    tuple(h[0] for h in hits), "; ".join(h[2] for h in hits))
