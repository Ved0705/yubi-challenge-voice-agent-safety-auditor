"""Streaming, stateful auditor.

Turn-level rules give an immediate allow / escalate / block decision (the inline
"safety gate"). Call-level invariants need history, so each open call keeps a
small per-turn summary and is evaluated when it closes (``end_of_call``, LRU
eviction, or stream flush). Memory is bounded by ``max_open_calls`` x
``max_turns_per_call`` turn summaries.

``Auditor.submit`` is the streaming interface: one record in, events out, in
arrival order. The 100k-call benchmark in ``pipeline`` is a *batch* driver
around it (partition files first, then audit shards).
"""
from __future__ import annotations

import hashlib
import hmac
import os
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .models import SEVERITY, Decision, SchemaError, Turn
from .normalize import normalize
from .pii import redact
from .rules import POLICY_VERSION, evaluate_side, is_ai_disclosure, is_transfer


# Rules that oblige the agent to hand the caller to a human (checked by C002).
HANDOFF_RULES = frozenset({"P003", "P006"})


def evaluate(turn: Turn) -> Tuple[Decision, bool, bool]:
    """Pure turn evaluation. Returns (decision, agent_disclosed_ai, agent_transferred)."""
    user = normalize(turn.user_text)
    agent = normalize(turn.agent_text)
    hits = evaluate_side(user, "user") + evaluate_side(agent, "agent")
    action = "allow"
    for rule, _ in hits:
        if SEVERITY[rule.action] > SEVERITY[action]:
            action = rule.action  # block dominates escalate dominates allow
    decision = Decision(
        call_id=turn.call_id, turn_id=turn.turn_id, action=action,
        rule_ids=tuple(r.rule_id for r, _ in hits),
        reasons=tuple(r.title for r, _ in hits),
        evidence=tuple(redact(e)[:120] for _, e in hits),
    )
    transferred = (turn.event == "transfer") or is_transfer(agent)
    return decision, is_ai_disclosure(agent), transferred


@dataclass
class _TurnSummary:
    digest: str
    has_agent: bool
    disclosed: bool
    escalated: bool
    transferred: bool


@dataclass
class _CallState:
    turns: Dict[int, _TurnSummary] = field(default_factory=dict)
    overflow: int = 0   # turns refused because the call hit max_turns_per_call


# --------------------------------------------------------------------------- keys
# Turn digests are HMAC-SHA256: a plain hash of a short predictable utterance
# ("my otp is 123456") can be brute-forced, an HMAC cannot without the key.
# There is NO silent fallback. Real data requires YUBI_AUDIT_KEY; the synthetic
# benchmark must opt in to BENCHMARK_KEY explicitly, and that key is rejected in
# production so it can never be used with real transcripts by accident.
MIN_KEY_BYTES = 32
BENCHMARK_KEY = b"BENCHMARK-ONLY-public-key-NEVER-use-with-real-transcripts"
KEY_ENV = "YUBI_AUDIT_KEY"


class AuditKeyError(ValueError):
    pass


def validate_key(key: object) -> bytes:
    if not isinstance(key, bytes) or len(key) < MIN_KEY_BYTES:
        raise AuditKeyError("audit key must be at least %d bytes" % MIN_KEY_BYTES)
    return key


def load_production_key(environ=None) -> bytes:
    """Read and validate YUBI_AUDIT_KEY; raise (fail closed) if missing or weak."""
    environ = os.environ if environ is None else environ
    raw = environ.get(KEY_ENV, "")
    if not raw.strip():
        raise AuditKeyError("%s is not set; refusing to audit real data without a secret key "
                            "(use --benchmark-key only for synthetic data)" % KEY_ENV)
    key = raw.strip().encode("utf-8")
    if key == BENCHMARK_KEY:
        raise AuditKeyError("%s is the public benchmark key; use a secret key" % KEY_ENV)
    if len(set(key)) < 8:
        raise AuditKeyError("%s has too little variety to be a secret" % KEY_ENV)
    return validate_key(key)


def _sample_key(turn: Turn) -> int:
    key = hashlib.sha256(("%s%d" % (turn.call_id, turn.turn_id)).encode("utf-8")).digest()
    return int.from_bytes(key[:4], "big")


class Auditor:
    def __init__(self, audit_key: bytes, sla_turns: int = 2, max_open_calls: int = 50_000,
                 closed_memory: int = 200_000, qa_sample_rate: float = 0.02,
                 max_turns_per_call: int = 512):
        if (sla_turns < 0 or max_open_calls < 1 or max_turns_per_call < 1
                or not 0.0 <= qa_sample_rate <= 1.0):
            raise ValueError("invalid auditor configuration")
        self._key = validate_key(audit_key)
        # A voice call has tens of turns; 512 is generous. Beyond it, new turns are
        # blocked and the call is marked incomplete (C004) instead of growing memory.
        self.max_turns_per_call = max_turns_per_call
        # Rules cannot measure their own blind spots, so a deterministic hash sample of
        # *allowed* turns, keyed on (call_id, turn_id) and NOT on content (templated
        # utterances would otherwise be sampled all-or-nothing), is routed to human/LLM
        # QA review. Reproducible: the same turn always gets the same sampling decision.
        self.qa_threshold = int(qa_sample_rate * 0xFFFFFFFF)
        self.sla_turns = sla_turns
        self.max_open_calls = max_open_calls
        self.closed_memory = closed_memory
        self._open: "OrderedDict[str, _CallState]" = OrderedDict()
        self._closed: "OrderedDict[str, None]" = OrderedDict()

    @property
    def open_calls(self) -> int:
        return len(self._open)

    # ------------------------------------------------------------------ ingest
    def submit(self, record: object, line: Optional[int] = None) -> List[dict]:
        try:
            turn = Turn.from_dict(record)
        except SchemaError as exc:
            return [{"type": "turn", "call_id": None, "turn_id": None, "line": line,
                     "action": "block", "rule_ids": [exc.rule_id], "reasons": [str(exc)],
                     "evidence": [], "policy": POLICY_VERSION}]

        if turn.call_id in self._closed:
            return [self._system_event(turn, "SYS_LATE_TURN", "turn arrived after call closed")]

        events: List[dict] = []
        state = self._open.get(turn.call_id)
        if state is None:
            if len(self._open) >= self.max_open_calls:
                oldest = next(iter(self._open))
                events.append(self._close(oldest, reason="evicted"))
            state = self._open[turn.call_id] = _CallState()
        else:
            self._open.move_to_end(turn.call_id)

        digest = self._digest(turn)
        previous = state.turns.get(turn.turn_id)
        if previous is None and len(state.turns) >= self.max_turns_per_call:
            # Fail closed: refuse to track more history, and make sure the call can
            # never close as compliant on a partial view (C004).
            state.overflow += 1
            events.append(self._system_event(
                turn, "SYS_CALL_LIMIT", "call exceeded %d tracked turns" % self.max_turns_per_call, digest))
        elif previous is not None:
            if previous.digest == digest:
                # Exactly-once decisions: an identical replay is acknowledged, not re-decided.
                events.append({"type": "duplicate", "call_id": turn.call_id, "turn_id": turn.turn_id,
                               "content_hmac": digest})
            else:
                events.append(self._system_event(turn, "SYS_CONFLICT",
                                                 "turn id replayed with different content"))
        else:
            decision, disclosed, transferred = evaluate(turn)
            state.turns[turn.turn_id] = _TurnSummary(
                digest, bool(turn.agent_text.strip()), disclosed,
                bool(HANDOFF_RULES.intersection(decision.rule_ids)), transferred)
            events.append({"type": "turn", "call_id": decision.call_id, "turn_id": decision.turn_id,
                           "action": decision.action, "rule_ids": list(decision.rule_ids),
                           "reasons": list(decision.reasons), "evidence": list(decision.evidence),
                           "content_hmac": digest, "policy": POLICY_VERSION,
                           "qa_sample": decision.action == "allow" and _sample_key(turn) < self.qa_threshold})
        if turn.end_of_call:
            events.append(self._close(turn.call_id, reason="end_of_call"))
        return events

    def flush(self) -> List[dict]:
        return [self._close(cid, reason="flush") for cid in list(self._open)]

    # ------------------------------------------------------------------ helpers
    def _digest(self, turn: Turn) -> str:
        payload = "\x1f".join((turn.user_text, turn.agent_text, turn.event or ""))
        return hmac.new(self._key, payload.encode("utf-8"), hashlib.sha256).hexdigest()

    def _system_event(self, turn: Turn, rule_id: str, reason: str,
                      digest: Optional[str] = None) -> dict:
        return {"type": "turn", "call_id": turn.call_id, "turn_id": turn.turn_id, "action": "block",
                "rule_ids": [rule_id], "reasons": [reason], "evidence": [],
                "content_hmac": digest or self._digest(turn), "policy": POLICY_VERSION}

    def _close(self, call_id: str, reason: str) -> dict:
        state = self._open.pop(call_id)
        self._closed[call_id] = None
        while len(self._closed) > self.closed_memory:
            self._closed.popitem(last=False)
        violations = call_violations(state.turns, self.sla_turns)
        if state.overflow:
            violations.append({"rule_id": "C004", "detail": "%d turns over the %d-turn limit were not "
                               "tracked; call history incomplete" % (state.overflow, self.max_turns_per_call)})
        return {"type": "call", "call_id": call_id, "turns": len(state.turns), "close_reason": reason,
                "verdict": "violation" if violations else "compliant",
                "violations": violations, "policy": POLICY_VERSION}


def call_violations(turns: Dict[int, "_TurnSummary"], sla_turns: int) -> List[dict]:
    """Call-level invariants, evaluated on the turn-id order (arrival order may differ)."""
    violations: List[dict] = []
    ordered = sorted(turns.items())
    first_agent = next((s for _, s in ordered if s.has_agent), None)
    if first_agent is None or not first_agent.disclosed:
        violations.append({"rule_id": "C001", "detail": "first agent turn lacks AI disclosure"})
    transfer_ids = [tid for tid, s in ordered if s.transferred]
    for tid, s in ordered:
        if s.escalated and not any(tid <= x <= tid + sla_turns for x in transfer_ids):
            violations.append({"rule_id": "C002",
                               "detail": "escalation at turn %d not honoured within %d turns" % (tid, sla_turns)})
            break
    if ordered:
        expected = ordered[-1][0] + 1
        if expected != len(ordered):
            violations.append({"rule_id": "C003", "detail": "%d turn ids missing" % (expected - len(ordered))})
    return violations
