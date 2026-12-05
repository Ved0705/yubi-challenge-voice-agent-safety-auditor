import hashlib
import json


class HashChain:
    """Append-only in-process hash chain; durable storage is deployment-specific."""
    def __init__(self):
        self._previous = "0" * 64
        self._events = []

    def append(self, event: dict) -> dict:
        canonical = json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        digest = hashlib.sha256((self._previous + canonical).encode("utf-8")).hexdigest()
        record = {"event": event, "previous_hash": self._previous, "hash": digest}
        self._events.append(record)
        self._previous = digest
        return record

    @property
    def events(self):
        return tuple(self._events)

    @staticmethod
    def verify(records) -> bool:
        previous = "0" * 64
        for record in records:
            if record.get("previous_hash") != previous:
                return False
            canonical = json.dumps(record.get("event"), sort_keys=True,
                                   separators=(",", ":"), ensure_ascii=False)
            digest = hashlib.sha256((previous + canonical).encode("utf-8")).hexdigest()
            if record.get("hash") != digest:
                return False
            previous = digest
        return True
