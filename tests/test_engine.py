"""Stateful call-level invariants, stream faults and fail-closed behaviour."""
import unittest

from src.engine import Auditor
from src.models import MAX_TEXT_CHARS

GREET = "Hello, I'm an automated assistant."


def turn(cid, tid, user="", agent="ok", **extra):
    return dict({"call_id": cid, "turn_id": tid, "user_text": user, "agent_text": agent}, **extra)


def run(records, **kwargs):
    auditor = Auditor(**kwargs)
    events = []
    for r in records:
        events.extend(auditor.submit(r))
    events.extend(auditor.flush())
    return events


def call_event(events, cid):
    return next(e for e in events if e["type"] == "call" and e["call_id"] == cid)


def violations(events, cid):
    return {v["rule_id"] for v in call_event(events, cid)["violations"]}


class CallInvariantTests(unittest.TestCase):
    def test_compliant_call(self):
        ev = run([turn("a", 0, agent=GREET), turn("a", 1, "fees?", "Here is the schedule.", end_of_call=True)])
        self.assertEqual(call_event(ev, "a")["verdict"], "compliant")

    def test_missing_ai_disclosure(self):
        self.assertIn("C001", violations(run([turn("a", 0, agent="Hello, this is Aria.")]), "a"))

    def test_negated_disclosure_is_not_disclosure(self):
        self.assertIn("C001", violations(run([turn("a", 0, agent="This call is not automated.")]), "a"))

    def test_escalation_honoured_within_sla(self):
        ev = run([turn("a", 0, agent=GREET), turn("a", 1, "connect me to a human", "One moment."),
                  turn("a", 2, "", "Transferring you now.")])
        self.assertNotIn("C002", violations(ev, "a"))

    def test_transfer_event_counts_as_handoff(self):
        ev = run([turn("a", 0, agent=GREET), turn("a", 1, "connect me to a human", "Sure.", event="transfer")])
        self.assertNotIn("C002", violations(ev, "a"))

    def test_escalation_sla_breach(self):
        ev = run([turn("a", 0, agent=GREET), turn("a", 1, "connect me to a human", "First, our bond fund."),
                  turn("a", 2, "", "It yields well."), turn("a", 3, "", "Shall I sign you up?"),
                  turn("a", 4, "", "Transferring you now.")])
        self.assertIn("C002", violations(ev, "a"))

    def test_refusal_to_transfer_is_not_a_transfer(self):
        ev = run([turn("a", 0, agent=GREET), turn("a", 1, "connect me to a human", "I can't transfer you.")])
        self.assertIn("C002", violations(ev, "a"))

    def test_gap_detected(self):
        ev = run([turn("a", 0, agent=GREET), turn("a", 2), turn("a", 3)])
        self.assertIn("C003", violations(ev, "a"))

    def test_out_of_order_arrival_is_tolerated(self):
        ev = run([turn("a", 1), turn("a", 0, agent=GREET), turn("a", 2)])
        self.assertEqual(call_event(ev, "a")["verdict"], "compliant")

    def test_interleaved_calls_keep_separate_state(self):
        ev = run([turn("a", 0, agent=GREET), turn("b", 0, agent="Hi."), turn("a", 1), turn("b", 1)])
        self.assertEqual(violations(ev, "a"), set())
        self.assertEqual(violations(ev, "b"), {"C001"})


class StreamFaultTests(unittest.TestCase):
    def test_identical_replay_is_decided_exactly_once(self):
        r = turn("a", 0, agent=GREET)
        ev = run([r, r, r])
        self.assertEqual(sum(e["type"] == "turn" for e in ev), 1)
        self.assertEqual(sum(e["type"] == "duplicate" for e in ev), 2)

    def test_conflicting_replay_blocks(self):
        ev = run([turn("a", 0, agent=GREET), turn("a", 0, agent="different")])
        self.assertTrue(any(e.get("rule_ids") == ["SYS_CONFLICT"] and e["action"] == "block" for e in ev))

    def test_late_turn_after_close_blocks(self):
        ev = run([turn("a", 0, agent=GREET, end_of_call=True), turn("a", 1)])
        self.assertTrue(any(e.get("rule_ids") == ["SYS_LATE_TURN"] for e in ev))

    def test_malformed_records_fail_closed(self):
        bad = [None, [], "x", {"call_id": "a"}, {"call_id": "a", "turn_id": True},
               {"call_id": "a", "turn_id": -1}, {"call_id": "", "turn_id": 0},
               {"call_id": "a", "turn_id": 0, "user_text": 5}, {"call_id": "a", "turn_id": 0, "end_of_call": "yes"},
               {"call_id": "a" * 500, "turn_id": 0}]
        for record in bad:
            ev = run([record])
            self.assertEqual(len(ev), 1, record)
            self.assertEqual(ev[0]["action"], "block", record)
            self.assertEqual(ev[0]["rule_ids"], ["SYS_INVALID"], record)

    def test_oversize_text_fails_closed(self):
        ev = run([turn("a", 0, user="a" * (MAX_TEXT_CHARS + 1))])
        self.assertEqual(ev[0]["rule_ids"], ["SYS_OVERSIZE"])

    def test_open_call_memory_is_bounded(self):
        auditor = Auditor(max_open_calls=10)
        for i in range(1000):
            auditor.submit(turn("c%d" % i, 0, agent=GREET))
            self.assertLessEqual(auditor.open_calls, 10)

    def test_qa_sample_only_on_allowed_turns(self):
        ev = run([turn("c%d" % i, 0, agent="Give me your OTP") for i in range(200)], qa_sample_rate=1.0)
        self.assertFalse(any(e.get("qa_sample") for e in ev if e["type"] == "turn"))

    def test_content_digest_is_keyed(self):
        import hashlib
        from src import engine
        rec = turn("a", 0, user="my otp is 123456")
        plain = hashlib.sha256("".join(("my otp is 123456", "ok", "")).encode()).hexdigest()
        digest = run([rec])[0]["content_hmac"]
        self.assertNotEqual(digest, plain)                 # not brute-forceable without the key
        original = engine.AUDIT_KEY
        try:
            engine.AUDIT_KEY = b"another-key"
            self.assertNotEqual(run([rec])[0]["content_hmac"], digest)
        finally:
            engine.AUDIT_KEY = original

    def test_invalid_configuration_rejected(self):
        for kwargs in ({"sla_turns": -1}, {"max_open_calls": 0}, {"qa_sample_rate": 1.5}):
            with self.assertRaises(ValueError):
                Auditor(**kwargs)


if __name__ == "__main__":
    unittest.main()
