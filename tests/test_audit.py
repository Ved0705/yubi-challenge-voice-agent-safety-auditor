"""Tamper-evidence of the audit log."""
import copy
import json
import tempfile
import unittest
from pathlib import Path

from src.audit import HashChain, canonical, genesis_for, verify_manifest


def chain_of(n, genesis="0" * 64):
    c = HashChain(genesis)
    return c, [c.append({"type": "turn", "i": i, "action": "allow"}) for i in range(n)]


class HashChainTests(unittest.TestCase):
    def test_valid_chain(self):
        c, recs = chain_of(5)
        self.assertEqual(HashChain.verify(recs, expected_head=c.head, expected_count=5), (True, "ok"))

    def test_empty_chain(self):
        self.assertTrue(HashChain.verify([])[0])

    def test_edit_detected(self):
        _, recs = chain_of(5)
        recs = copy.deepcopy(recs)
        recs[2]["event"]["action"] = "block"
        self.assertFalse(HashChain.verify(recs)[0])

    def test_reorder_detected(self):
        _, recs = chain_of(5)
        recs[1], recs[2] = recs[2], recs[1]
        self.assertFalse(HashChain.verify(recs)[0])

    def test_deletion_detected(self):
        _, recs = chain_of(5)
        del recs[2]
        self.assertFalse(HashChain.verify(recs)[0])

    def test_tail_truncation_detected_via_manifest_head(self):
        c, recs = chain_of(5)
        self.assertTrue(HashChain.verify(recs[:3])[0])           # a bare chain cannot see truncation...
        self.assertFalse(HashChain.verify(recs[:3], expected_head=c.head, expected_count=5)[0])  # ...the manifest can

    def test_wrong_genesis_detected(self):
        _, recs = chain_of(3, genesis_for(1))
        self.assertFalse(HashChain.verify(recs, genesis_for(2))[0])

    def test_rehashed_forgery_detected_by_manifest(self):
        c, recs = chain_of(3)
        forged = HashChain()
        fake = [forged.append(dict(r["event"], action="block")) for r in recs]
        self.assertTrue(HashChain.verify(fake)[0])                # internally consistent forgery...
        self.assertFalse(HashChain.verify(fake, expected_head=c.head)[0])  # ...fails the anchored head

    def test_manifest_verification_on_disk(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            c, recs = chain_of(4, genesis_for(0))
            (d / "shard-00.jsonl").write_text("".join(canonical(r) + "\n" for r in recs), encoding="utf-8")
            manifest = {"shards": [{"file": "shard-00.jsonl", "genesis": c.genesis, "head": c.head, "count": 4}]}
            (d / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            self.assertTrue(verify_manifest(d / "manifest.json")[0])
            lines = (d / "shard-00.jsonl").read_text(encoding="utf-8").splitlines()
            (d / "shard-00.jsonl").write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
            self.assertFalse(verify_manifest(d / "manifest.json")[0])


if __name__ == "__main__":
    unittest.main()
