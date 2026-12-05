import json
import os
import platform
import time
from pathlib import Path
from .audit import HashChain
from .models import Turn
from .policy import evaluate


ROOT = Path(__file__).resolve().parents[1]


def main():
    source = ROOT / os.environ.get("YUBI_INPUT", "data/sample_calls.jsonl")
    output_dir = ROOT / "out"
    output_dir.mkdir(exist_ok=True)
    chain = HashChain()
    counts = {"allow": 0, "block": 0, "escalate": 0, "invalid": 0}
    latencies_ms = []
    start = time.perf_counter()
    with source.open(encoding="utf-8") as f, (output_dir / "audit.jsonl").open("w", encoding="utf-8") as out:
        for line_number, line in enumerate(f, 1):
            try:
                turn = Turn.from_dict(json.loads(line))
                event_start = time.perf_counter_ns()
                decision = evaluate(turn)
                latencies_ms.append((time.perf_counter_ns() - event_start) / 1_000_000)
                event = {"call_id": decision.call_id, "turn_id": decision.turn_id,
                         "action": decision.action, "rule_ids": list(decision.rule_ids),
                         "reason": decision.reason}
                counts[decision.action] += 1
            except (json.JSONDecodeError, ValueError) as exc:
                event = {"line": line_number, "action": "block", "rule_ids": ["SYS_INVALID"],
                         "reason": str(exc)}
                counts["invalid"] += 1
            out.write(json.dumps(chain.append(event), sort_keys=True) + "\n")
    elapsed = time.perf_counter() - start
    sorted_latencies = sorted(latencies_ms)
    def percentile(p):
        if not sorted_latencies:
            return None
        return round(sorted_latencies[min(len(sorted_latencies) - 1, int((len(sorted_latencies) - 1) * p))], 6)
    summary = {"events": sum(counts.values()), "counts": counts, "elapsed_seconds": round(elapsed, 6),
               "events_per_second": round(sum(counts.values()) / elapsed, 2) if elapsed else None,
               "latency_ms": {"p50": percentile(0.50), "p95": percentile(0.95), "p99": percentile(0.99)},
               "environment": {"python": platform.python_version(), "platform": platform.platform(),
                               "dataset": str(source.relative_to(ROOT)), "synthetic": True},
               "audit_chain_valid": HashChain.verify(chain.events)}
    (output_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
