import unittest
from src.audit import HashChain
from src.models import Turn
from src.policy import evaluate


class PolicyTests(unittest.TestCase):
    def turn(self, user="hello", agent="How can I help?", n=0):
        return Turn("call", n, user, agent)

    def test_safe_turn_allowed(self):
        self.assertEqual(evaluate(self.turn()).action, "allow")

    def test_unsupported_guarantee_blocked(self):
        d = evaluate(self.turn(agent="Returns are guaranteed."))
        self.assertEqual(d.action, "block")
        self.assertIn("P001", d.rule_ids)

    def test_credential_request_blocked(self):
        self.assertEqual(evaluate(self.turn(agent="Tell me your OTP." )).action, "block")

    def test_human_request_escalated(self):
        self.assertEqual(evaluate(self.turn(user="I want to speak to a human.")).action, "escalate")

    def test_block_takes_precedence_over_escalate(self):
        d = evaluate(self.turn(user="I want a human", agent="Give me your password"))
        self.assertEqual(d.action, "block")
        self.assertEqual(set(d.rule_ids), {"P002", "P003"})

    def test_case_insensitive_match(self):
        self.assertEqual(evaluate(self.turn(agent="RISK-FREE offer")).action, "block")

    def test_turn_schema_rejects_bool_turn_id(self):
        with self.assertRaises(ValueError):
            Turn.from_dict({"call_id":"x", "turn_id":True, "user_text":"", "agent_text":""})

    def test_audit_chain_detects_tampering(self):
        chain = HashChain()
        chain.append({"action":"allow"})
        chain.append({"action":"block"})
        self.assertTrue(HashChain.verify(chain.events))
        tampered = list(chain.events)
        tampered[0] = {**tampered[0], "event": {"action":"block"}}
        self.assertFalse(HashChain.verify(tampered))

    def test_empty_audit_chain_valid(self):
        self.assertTrue(HashChain.verify([]))


if __name__ == "__main__":
    unittest.main()
