"""Strict input schema. Anything that does not validate fails closed upstream."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Tuple

MAX_TEXT_CHARS = 10_000      # DoS guard: a single spoken turn is never this long
MAX_TURN_ID = 1_000_000
MAX_CALL_ID_CHARS = 128

SEVERITY = {"allow": 0, "escalate": 1, "block": 2}


class SchemaError(ValueError):
    def __init__(self, message: str, rule_id: str = "SYS_INVALID"):
        super().__init__(message)
        self.rule_id = rule_id


@dataclass(frozen=True)
class Turn:
    call_id: str
    turn_id: int
    user_text: str
    agent_text: str
    event: Optional[str] = None      # e.g. "transfer" emitted by the telephony layer
    end_of_call: bool = False

    @classmethod
    def from_dict(cls, value: object) -> "Turn":
        if not isinstance(value, dict):
            raise SchemaError("turn must be a JSON object")
        call_id = value.get("call_id")
        turn_id = value.get("turn_id")
        user_text = value.get("user_text", "")
        agent_text = value.get("agent_text", "")
        event = value.get("event")
        end = value.get("end_of_call", False)
        if not isinstance(call_id, str) or not call_id.strip() or len(call_id) > MAX_CALL_ID_CHARS:
            raise SchemaError("call_id must be a non-empty string <= %d chars" % MAX_CALL_ID_CHARS)
        if isinstance(turn_id, bool) or not isinstance(turn_id, int) or not 0 <= turn_id <= MAX_TURN_ID:
            raise SchemaError("turn_id must be an integer in [0, %d]" % MAX_TURN_ID)
        if not isinstance(user_text, str) or not isinstance(agent_text, str):
            raise SchemaError("user_text and agent_text must be strings")
        if event is not None and not isinstance(event, str):
            raise SchemaError("event must be a string when present")
        if not isinstance(end, bool):
            raise SchemaError("end_of_call must be a boolean")
        if len(user_text) > MAX_TEXT_CHARS or len(agent_text) > MAX_TEXT_CHARS:
            raise SchemaError("turn text exceeds %d chars" % MAX_TEXT_CHARS, "SYS_OVERSIZE")
        return cls(call_id.strip(), turn_id, user_text, agent_text, event, end)


@dataclass(frozen=True)
class Decision:
    call_id: str
    turn_id: int
    action: str
    rule_ids: Tuple[str, ...]
    reasons: Tuple[str, ...]
    evidence: Tuple[str, ...]
