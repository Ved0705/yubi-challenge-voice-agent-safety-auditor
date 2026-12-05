"""Tamper-evident audit log: one SHA-256 hash chain per shard plus a manifest.

Each record commits to the previous record's hash, so editing, deleting,
inserting or reordering any record breaks verification. Truncation (dropping
the tail) is detected by comparing against the head hash and record count
stored in the manifest. Shards are independent chains so workers never contend
on a single global lock.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Iterable, Optional, Tuple


def canonical(event: dict) -> str:
    return json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def genesis_for(shard: int) -> str:
    return hashlib.sha256(("yubi-voice-audit/shard/%d" % shard).encode()).hexdigest()


class HashChain:
    def __init__(self, genesis: str = "0" * 64):
        self.genesis = genesis
        self.head = genesis
        self.count = 0

    def append(self, event: dict) -> dict:
        digest = hashlib.sha256((self.head + canonical(event)).encode("utf-8")).hexdigest()
        record = {"seq": self.count, "event": event, "previous_hash": self.head, "hash": digest}
        self.head = digest
        self.count += 1
        return record

    @staticmethod
    def verify(records: Iterable[dict], genesis: str = "0" * 64,
               expected_head: Optional[str] = None,
               expected_count: Optional[int] = None) -> Tuple[bool, str]:
        previous, n = genesis, 0
        for record in records:
            if not isinstance(record, dict) or record.get("seq") != n:
                return False, "sequence break at record %d" % n
            if record.get("previous_hash") != previous:
                return False, "broken link at record %d" % n
            digest = hashlib.sha256((previous + canonical(record.get("event"))).encode("utf-8")).hexdigest()
            if record.get("hash") != digest:
                return False, "hash mismatch at record %d" % n
            previous, n = digest, n + 1
        if expected_count is not None and n != expected_count:
            return False, "record count %d != manifest %d (truncation?)" % (n, expected_count)
        if expected_head is not None and previous != expected_head:
            return False, "head hash does not match manifest"
        return True, "ok"


def verify_manifest(manifest_path: Path) -> Tuple[bool, str]:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    for shard in manifest["shards"]:
        path = manifest_path.parent / shard["file"]

        def records():
            with path.open(encoding="utf-8") as f:
                for line in f:
                    try:
                        yield json.loads(line)
                    except json.JSONDecodeError:
                        yield None
        ok, why = HashChain.verify(records(), shard["genesis"], shard["head"], shard["count"])
        if not ok:
            return False, "%s: %s" % (shard["file"], why)
    return True, "%d shards verified" % len(manifest["shards"])
