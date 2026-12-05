"""Per-call memory bound (fail closed) and audit-key handling (no silent fallback)."""
import hashlib
import unittest

from src.engine import (BENCHMARK_KEY, MIN_KEY_BYTES, AuditKeyError, Auditor,
                        load_production_key, validate_key)

GREET = "Hello, I'm an automated assistant."
SECRET = b"k3y-for-tests-only-0123456789-abcdefghijklmnop"


def turn(tid, user="", agent="Here is the schedule.", **extra):
    return dict({"call_id": "long", "turn_id": tid, "user_text": user, "agent_text": agent}, **extra)


def run(records, **kwargs):
    auditor = Auditor(BENCHMARK_KEY, **kwargs)
    events = []
    for r in records:
        events.extend(auditor.submit(r))
    events.extend(auditor.flush())
    return auditor, events


def call_event(events):
    return next(e for e in events if e["type"] == "call")


class PerCallLimitTests(unittest.TestCase):
    def test_just_below_limit_behaves_normally(self):
        records = [turn(0, agent=GREET)] + [turn(i) for i in range(1, 10)]
        _, ev = run(records, max_turns_per_call=10)
        self.assertFalse(any("SYS_CALL_LIMIT" in e.get("rule_ids", []) for e in ev))
        self.assertEqual(call_event(ev)["verdict"], "compliant")
        self.assertEqual(call_event(ev)["turns"], 10)

    def test_over_limit_blocks_and_call_cannot_be_compliant(self):
        records = [turn(0, agent=GREET)] + [turn(i) for i in range(1, 15)]
        _, ev = run(records, max_turns_per_call=10)
        limited = [e for e in ev if "SYS_CALL_LIMIT" in e.get("rule_ids", [])]
        self.assertEqual(len(limited), 5)
        self.assertTrue(all(e["action"] == "block" for e in limited))
        call = call_event(ev)
        self.assertEqual(call["verdict"], "violation")
        self.assertIn("C004", {v["rule_id"] for v in call["violations"]})
        self.assertEqual(call["turns"], 10)                     # memory stayed bounded

    def test_state_never_exceeds_limit_under_attack(self):
        auditor = Auditor(BENCHMARK_KEY, max_turns_per_call=50)
        for i in range(5000):
            auditor.submit(turn(i))
        self.assertLessEqual(len(auditor._open["long"].turns), 50)

    def test_duplicates_and_conflicts_still_work_at_the_limit(self):
        records = [turn(0, agent=GREET)] + [turn(i) for i in range(1, 10)]
        records += [turn(5), turn(6, agent="different text")]   # replay + conflict of tracked turns
        _, ev = run(records, max_turns_per_call=10)
        self.assertEqual(sum(e["type"] == "duplicate" for e in ev), 1)
        self.assertEqual(sum("SYS_CONFLICT" in e.get("rule_ids", []) for e in ev), 1)
        self.assertFalse(any("SYS_CALL_LIMIT" in e.get("rule_ids", []) for e in ev))

    def test_out_of_order_within_limit(self):
        records = [turn(3), turn(1), turn(0, agent=GREET), turn(2)]
        _, ev = run(records, max_turns_per_call=4)
        self.assertEqual(call_event(ev)["verdict"], "compliant")

    def test_policy_violations_still_detected_below_limit(self):
        records = [turn(0, agent=GREET), turn(1, agent="Returns are guaranteed at 12%.")]
        _, ev = run(records, max_turns_per_call=2)
        self.assertIn("P001", next(e for e in ev if e.get("turn_id") == 1)["rule_ids"])


class AuditKeyTests(unittest.TestCase):
    def test_missing_key_fails_closed(self):
        for env in ({}, {"YUBI_AUDIT_KEY": ""}, {"YUBI_AUDIT_KEY": "   "}):
            with self.assertRaises(AuditKeyError):
                load_production_key(env)

    def test_short_key_rejected(self):
        with self.assertRaises(AuditKeyError):
            load_production_key({"YUBI_AUDIT_KEY": "x" * (MIN_KEY_BYTES - 1)})

    def test_low_entropy_key_rejected(self):
        with self.assertRaises(AuditKeyError):
            load_production_key({"YUBI_AUDIT_KEY": "a" * 64})

    def test_benchmark_key_rejected_in_production(self):
        with self.assertRaises(AuditKeyError):
            load_production_key({"YUBI_AUDIT_KEY": BENCHMARK_KEY.decode()})

    def test_configured_key_accepted(self):
        self.assertEqual(load_production_key({"YUBI_AUDIT_KEY": SECRET.decode()}), SECRET)

    def test_auditor_requires_valid_key(self):
        for bad in (None, b"", b"short", "string-not-bytes" * 4):
            with self.assertRaises(AuditKeyError):
                Auditor(bad)

    def test_digest_is_hmac_not_plain_hash_and_depends_on_key(self):
        record = turn(0, user="my otp is 123456", agent="ok")
        plain = hashlib.sha256("\x1f".join(("my otp is 123456", "ok", "")).encode()).hexdigest()
        a = Auditor(BENCHMARK_KEY).submit(record)[0]["content_hmac"]
        b = Auditor(SECRET).submit(record)[0]["content_hmac"]
        self.assertNotEqual(a, plain)
        self.assertNotEqual(a, b)

    def test_duplicate_detection_consistent_under_configured_key(self):
        auditor = Auditor(SECRET)
        auditor.submit(turn(0, agent=GREET))
        self.assertEqual(auditor.submit(turn(0, agent=GREET))[0]["type"], "duplicate")
        self.assertIn("SYS_CONFLICT", auditor.submit(turn(0, agent="changed"))[0]["rule_ids"])

    def test_validate_key(self):
        self.assertEqual(validate_key(SECRET), SECRET)


if __name__ == "__main__":
    unittest.main()


class CliKeyPathTests(unittest.TestCase):
    """The real-data CLI path must refuse to run, and write nothing, without a valid key."""

    def _audit(self, env_value):
        import os
        import tempfile
        from pathlib import Path
        from unittest import mock
        from src import cli
        fixture = Path(__file__).with_name("fixtures") / "sample_calls.jsonl"
        env = {k: v for k, v in os.environ.items() if k != "YUBI_AUDIT_KEY"}
        if env_value is not None:
            env["YUBI_AUDIT_KEY"] = env_value
        with tempfile.TemporaryDirectory() as out, mock.patch.dict(os.environ, env, clear=True):
            code = cli.main(["audit", str(fixture), "--workers", "1", "--out", out])
            return code, list(Path(out).iterdir())

    def test_missing_key_exits_2_and_writes_nothing(self):
        self.assertEqual(self._audit(None), (2, []))

    def test_weak_key_exits_2_and_writes_nothing(self):
        self.assertEqual(self._audit("short"), (2, []))
