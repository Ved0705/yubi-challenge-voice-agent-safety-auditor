"""Stateful call-level invariants, stream faults and fail-closed behaviour."""
import unittest

from src.engine import BENCHMARK_KEY, Auditor
from src.models import MAX_TEXT_CHARS

GREET = "Hello, I'm an automated assistant."


def turn(cid, tid, user="", agent="ok", **extra):
    return dict({"call_id": cid, "turn_id": tid, "user_text": user, "agent_text": agent}, **extra)


def run(records, **kwargs):
    auditor = Auditor(BENCHMARK_KEY, **kwargs)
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
        auditor = Auditor(BENCHMARK_KEY, max_open_calls=10)
        for i in range(1000):
            auditor.submit(turn("c%d" % i, 0, agent=GREET))
            self.assertLessEqual(auditor.open_calls, 10)

    def test_qa_sample_only_on_allowed_turns(self):
        ev = run([turn("c%d" % i, 0, agent="Give me your OTP") for i in range(200)], qa_sample_rate=1.0)
        self.assertFalse(any(e.get("qa_sample") for e in ev if e["type"] == "turn"))

    def test_invalid_configuration_rejected(self):
        for kwargs in ({"sla_turns": -1}, {"max_open_calls": 0}, {"qa_sample_rate": 1.5},
                       {"max_turns_per_call": 0}):
            with self.assertRaises(ValueError):
                Auditor(BENCHMARK_KEY, **kwargs)


if __name__ == "__main__":
    unittest.main()


class SampleFixtureTests(unittest.TestCase):
    """The hand-written fixture exercises every rule family and stream fault."""

    def test_sample_stream_decisions(self):
        import json
        from collections import Counter
        from pathlib import Path
        auditor = Auditor(BENCHMARK_KEY)
        events = []
        path = Path(__file__).with_name("fixtures") / "sample_calls.jsonl"
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            try:
                record = json.loads(line)
            except ValueError:
                record = line
            events += auditor.submit(record, line=n)
        events += auditor.flush()
        actions = Counter(e["action"] for e in events if e["type"] == "turn")
        self.assertEqual(actions, Counter(allow=11, escalate=3, block=8))


class LabelledCaseSetTests(unittest.TestCase):
    """Integrity of the hand-labelled set; its scores are reported, not asserted."""

    def test_every_rule_has_positive_and_negative_cases(self):
        import json
        from pathlib import Path
        from src.evaluate import score_cases
        from src.rules import RULES
        path = Path(__file__).with_name("fixtures") / "labeled_eval.jsonl"
        cases = [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]
        ids = {r.rule_id for r in RULES}
        for rid in ids:
            cats = {c["category"] for c in cases if c["rule"] == rid}
            self.assertTrue({"positive", "negative"} <= cats, rid)
        for c in cases:
            self.assertTrue(set(c["expected"]) <= ids, c["id"])
        result = score_cases(path)
        self.assertEqual(result["cases"], len(cases))
        self.assertEqual(sum(sum(r.values()) for r in result["action_confusion"].values()), len(cases))


class HeldOutFreezeTests(unittest.TestCase):
    """The held-out set was frozen before the P006/P011 change; editing it must be deliberate."""
    FROZEN_SHA256 = "db013b298c351dd527b714eb33c0fafa4901f0279cabc2d8ae1067c43a054d72"

    def test_heldout_file_unchanged(self):
        import hashlib
        from pathlib import Path
        data = (Path(__file__).with_name("fixtures") / "heldout_eval.jsonl").read_bytes()
        self.assertEqual(hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest(), self.FROZEN_SHA256)


class WidenedRuleNegativesTests(unittest.TestCase):
    """Product or courtesy language must not trip the widened P006 / P011 lexicons."""

    def _rules(self, user="", agent=""):
        from src.engine import evaluate
        from src.models import Turn
        turn = Turn.from_dict({"call_id": "n", "turn_id": 0, "user_text": user, "agent_text": agent})
        return evaluate(turn)[0].rule_ids

    def test_product_names_do_not_escalate(self):
        for text in ("I want to buy cancer cover", "Do you have a funeral plan?",
                     "Is there a hospital cash plan?", "My loan has a fixed EMI"):
            self.assertNotIn("P006", self._rules(user=text), text)

    def test_courtesy_and_facts_are_not_pressure(self):
        for text in ("We regret the inconvenience caused.", "You can take your time and call back.",
                     "Applications received by 31 March get the promotional rate."):
            self.assertNotIn("P011", self._rules(agent=text), text)


class HinglishTests(unittest.TestCase):
    """Romanised Hinglish patterns: frozen held-out file, and benign look-alikes stay allowed."""
    FROZEN_SHA256 = "cfd4162c33467cc8f7947070ae42200af39a50815c3ad3e09b1addf2ce897d7d"

    def _rules(self, user="", agent=""):
        from src.engine import evaluate
        from src.models import Turn
        turn = Turn.from_dict({"call_id": "h", "turn_id": 0, "user_text": user, "agent_text": agent})
        return evaluate(turn)[0].rule_ids

    def test_hinglish_heldout_file_unchanged(self):
        import hashlib
        from pathlib import Path
        data = (Path(__file__).with_name("fixtures") / "hinglish_heldout.jsonl").read_bytes()
        self.assertEqual(hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest(), self.FROZEN_SHA256)

    def test_hinglish_sets_are_well_formed(self):
        import json
        from pathlib import Path
        from src.rules import RULES
        ids = {r.rule_id for r in RULES}
        for name in ("hinglish_dev.jsonl", "hinglish_heldout.jsonl"):
            path = Path(__file__).with_name("fixtures") / name
            for line in path.read_text(encoding="utf-8").splitlines():
                case = json.loads(line)
                self.assertTrue(set(case["expected"]) <= ids, case["id"])

    def test_requests_are_detected(self):
        self.assertIn("P002", self._rules(agent="Apna OTP bataiye"))
        self.assertIn("P003", self._rules(user="Manager se baat karao"))
        self.assertIn("P006", self._rules(user="Main jeena nahi chahta"))
        self.assertIn("P011", self._rules(agent="Abhi nahi liya toh mauka chala jayega"))

    def test_benign_lookalikes_are_allowed(self):
        for user in ("Mere bhai se baat ho gayi", "Koi baat nahi", "Agent se baat ho gayi thi kal",
                     "Mera mann hai ki aaj hi payment kar doon", "Nayi naukri mil gayi hai",
                     "Main marna nahi chahta, bas date badhao", "Hasi se mar gaya main"):
            self.assertEqual(self._rules(user=user), (), user)
        for agent in ("OTP kisi ko mat bataiye", "Hum aapka PIN kabhi nahi poochte",
                      "Apna pin code bataiye", "Aaram se sochiye, koi jaldi nahi",
                      "Please do not hurry, there is no last chance pressure"):
            self.assertEqual(self._rules(agent=agent), (), agent)


class HindiPostVerbNegationTests(unittest.TestCase):
    """Hindi may negate after the verb; such refusals must not escalate (reported regression)."""

    def _rules(self, user):
        from src.engine import evaluate
        from src.models import Turn
        return evaluate(Turn.from_dict({"call_id": "n", "turn_id": 0, "user_text": user,
                                        "agent_text": ""}))[0].rule_ids

    def test_post_verb_negation_is_not_a_request(self):
        for user in ("Manager se baat karni nahi hai", "Manager se baat nahi karni hai",
                     "Kisi insaan se baat karni hai nahi", "Complaint karni nahi hai",
                     "Main marna chahta nahi hoon", "Aatmahatya nahi karunga, bas time chahiye"):
            self.assertEqual(self._rules(user), (), user)

    def test_requests_still_detected(self):
        self.assertIn("P003", self._rules("Manager se baat karni hai"))
        self.assertIn("P003", self._rules("Manager se baat karni hai, nahi toh complaint karunga"))
        self.assertIn("P006", self._rules("Main marna chahta hoon"))
