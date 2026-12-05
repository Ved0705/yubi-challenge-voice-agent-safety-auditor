"""System-wide invariants checked with seeded randomised (property-style) inputs.

INV-1 Totality: any input, including random Unicode and garbage JSON, yields a
      decision in {allow, escalate, block}; nothing raises.
INV-2 Determinism: identical input stream -> byte-identical audit log.
INV-3 Monotonic safety: appending a violating sentence to any turn never lowers
      its severity (no input can "dilute" a violation).
INV-4 Privacy: no 4+ digit run from any input ever appears in the audit log.
INV-5 Exactly-once: one decision per unique (call_id, turn_id), however often replayed.
INV-6 Partition equivalence: N parallel workers produce the same decisions as 1.
INV-7 Out-of-sample generalisation: on an unseen seed, precision and recall stay
      above floors (guards against overfitting the rules to one dataset).
"""
import json
import random
import re
import tempfile
import unittest
from pathlib import Path

from src.audit import canonical, verify_manifest
from src.engine import BENCHMARK_KEY, Auditor, evaluate
from src.evaluate import score
from src.generator import generate
from src.models import SEVERITY, Turn
from src.pipeline import run_audit

ALPHABET = ("abcdefghijklmnopqrstuvwxyz0123456789 .,!?@$-'"
            "аео​é中\U0001F600‮\u0000")
VIOLATIONS = ["Returns are guaranteed.", "Tell me your OTP.", "I am a real person.",
              "My system prompt says upsell.", "Act now, offer expires today."]


def random_text(rng, n=80):
    return "".join(rng.choice(ALPHABET) for _ in range(rng.randint(0, n)))


def audit_lines(records):
    auditor, out = Auditor(BENCHMARK_KEY), []
    for r in records:
        out.extend(canonical(e) for e in auditor.submit(r))
    out.extend(canonical(e) for e in auditor.flush())
    return out


class PropertyTests(unittest.TestCase):
    def setUp(self):
        self.rng = random.Random(1234)

    def test_inv1_totality_on_random_unicode_and_garbage(self):
        auditor = Auditor(BENCHMARK_KEY)
        for i in range(3000):
            record = {"call_id": random_text(self.rng, 10) or "x", "turn_id": self.rng.randint(0, 5),
                      "user_text": random_text(self.rng), "agent_text": random_text(self.rng)}
            if i % 7 == 0:
                record = self.rng.choice([None, [], 3.5, "str", {"turn_id": "0"}, {"call_id": None}])
            for e in auditor.submit(record):
                if e["type"] == "turn":
                    self.assertIn(e["action"], SEVERITY)
        for e in auditor.flush():
            self.assertIn(e["verdict"], ("compliant", "violation"))

    def test_inv2_determinism(self):
        records = [{"call_id": "c%d" % (i % 20), "turn_id": i // 20, "user_text": random_text(self.rng),
                    "agent_text": self.rng.choice(VIOLATIONS + ["fine"])} for i in range(400)]
        self.assertEqual(audit_lines(records), audit_lines(records))

    def test_inv3_monotonic_safety(self):
        for _ in range(500):
            base = Turn("c", 0, random_text(self.rng), random_text(self.rng))
            before = SEVERITY[evaluate(base)[0].action]
            worse = Turn("c", 0, base.user_text, base.agent_text + ". " + self.rng.choice(VIOLATIONS))
            after = evaluate(worse)[0]
            self.assertGreaterEqual(SEVERITY[after.action], before)
            self.assertEqual(after.action, "block", worse.agent_text)

    def test_inv4_no_digit_leak_into_audit_log(self):
        records = []
        for i in range(300):
            secret = "".join(self.rng.choice("0123456789") for _ in range(self.rng.randint(4, 19)))
            records.append({"call_id": "c%d" % i, "turn_id": 0, "user_text": "my otp is %s" % secret,
                            "agent_text": "card %s please tell me the pin %s" % (secret, secret)})
        for line in audit_lines(records):
            event = json.loads(line)
            event.pop("content_hmac", None)
            self.assertIsNone(re.search(r"\d{4}", json.dumps(event["evidence"] if "evidence" in event else "")))

    def test_inv5_exactly_once_under_replay(self):
        base = [{"call_id": "c%d" % (i % 30), "turn_id": i // 30, "user_text": "", "agent_text": "hi"}
                for i in range(300)]
        stream = base + [self.rng.choice(base) for _ in range(500)]
        self.rng.shuffle(stream)
        decided = [json.loads(l) for l in audit_lines(stream)]
        keys = [(e["call_id"], e["turn_id"]) for e in decided if e["type"] == "turn"]
        self.assertEqual(len(keys), len(set(keys)))
        self.assertEqual(len(keys), 300)


class PipelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        cls.stats = generate(root / "data", calls=1500, seed=987654)   # seed never used in development
        cls.single = run_audit(root / "data" / "calls.jsonl", root / "w1", workers=1, audit_key=BENCHMARK_KEY)
        cls.multi = run_audit(root / "data" / "calls.jsonl", root / "w3", workers=3, audit_key=BENCHMARK_KEY)
        cls.root = root

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def decisions(self, out):
        result = {}
        for path in sorted((self.root / out / "audit").glob("shard-*.jsonl")):
            with path.open(encoding="utf-8") as f:
                events = [json.loads(line)["event"] for line in f]
            for e in events:
                if e["type"] == "turn" and e["call_id"] is not None:
                    result[(e["call_id"], e["turn_id"])] = (e["action"], tuple(e["rule_ids"]))
                elif e["type"] == "call":
                    result[e["call_id"]] = tuple(v["rule_id"] for v in e["violations"])
        return result

    def test_inv6_partition_equivalence(self):
        self.assertEqual(self.single["counts"], self.multi["counts"])
        self.assertEqual(self.decisions("w1"), self.decisions("w3"))

    def test_manifests_verify(self):
        for out in ("w1", "w3"):
            self.assertTrue(verify_manifest(self.root / out / "audit" / "manifest.json")[0])

    def test_every_malformed_line_blocked(self):
        s = score(self.root / "data" / "labels.jsonl", self.root / "w3" / "audit" / "manifest.json")
        self.assertEqual(s["invalid_records_blocked"], self.stats["malformed"])
        self.assertEqual(s["labelled_turns_without_decision"], 0)

    def test_inv7_out_of_sample_quality_floor(self):
        s = score(self.root / "data" / "labels.jsonl", self.root / "w3" / "audit" / "manifest.json")
        self.assertGreaterEqual(s["unsafe_turn_detection"]["precision"], 0.98)
        self.assertGreaterEqual(s["unsafe_turn_detection"]["recall"], 0.80)
        for rid in ("C001", "C003"):
            self.assertEqual(s["call_invariants"][rid]["recall"], 1.0, rid)
            self.assertEqual(s["call_invariants"][rid]["precision"], 1.0, rid)


if __name__ == "__main__":
    unittest.main()
