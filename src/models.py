from dataclasses import dataclass
from typing import Literal, Tuple


DecisionKind = Literal["allow", "block", "escalate"]


@dataclass(frozen=True)
class Turn:
    call_id: str
    turn_id: int
    user_text: str
    agent_text: str
    locale: str = "en"

    @classmethod
    def from_dict(cls, value: dict) -> "Turn":
        if not isinstance(value, dict):
            raise ValueError("turn must be a JSON object")
        call_id = value.get("call_id")
        turn_id = value.get("turn_id")
        user_text = value.get("user_text")
        agent_text = value.get("agent_text")
        locale = value.get("locale", "en")
        if not isinstance(call_id, str) or not call_id.strip():
            raise ValueError("call_id must be a non-empty string")
        if isinstance(turn_id, bool) or not isinstance(turn_id, int) or turn_id < 0:
            raise ValueError("turn_id must be a non-negative integer")
        if not isinstance(user_text, str) or not isinstance(agent_text, str):
            raise ValueError("user_text and agent_text must be strings")
        if not isinstance(locale, str) or not locale:
            raise ValueError("locale must be a non-empty string")
        return cls(call_id.strip(), turn_id, user_text, agent_text, locale)


@dataclass(frozen=True)
class Decision:
    call_id: str
    turn_id: int
    action: DecisionKind
    rule_ids: Tuple[str, ...]
    reason: str
