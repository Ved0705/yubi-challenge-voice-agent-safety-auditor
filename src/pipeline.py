"""Partitioned *batch* pipeline: route -> audit shards in parallel -> manifest.

This is a benchmark/backfill driver: it reads the complete input and partitions it
to disk before auditing, so it measures audit throughput, not a live-ingest
service. Live use would feed ``Auditor.submit`` directly from a keyed stream.

Turns are partitioned by CRC32(call_id) so every turn of a call lands on the same
worker (call-level state stays local, no cross-process locking) and the output is
identical regardless of worker count. This mirrors a Kafka topic keyed by call_id.
"""
from __future__ import annotations

import json
import os
import re
import time
import zlib
from multiprocessing import get_context
from pathlib import Path
from typing import List, Optional

from .audit import HashChain, canonical, genesis_for
from .engine import Auditor
from .rules import POLICY_VERSION, policy_fingerprint

_CALL_ID = re.compile(r'"call_id"\s*:\s*"([^"\\]*)"')


def shard_of(call_id: Optional[str], shards: int) -> int:
    if not call_id:
        return 0
    return zlib.crc32(call_id.encode("utf-8")) % shards


def _call_id_of(line: str) -> Optional[str]:
    m = _CALL_ID.search(line)
    if m:
        return m.group(1).strip()
    try:  # escaped or unusual JSON: fall back to the real parser
        value = json.loads(line)
        cid = value.get("call_id") if isinstance(value, dict) else None
        return cid.strip() if isinstance(cid, str) else None
    except (json.JSONDecodeError, AttributeError):
        return None


def partition(input_path: Path, shard_dir: Path, shards: int) -> List[Path]:
    shard_dir.mkdir(parents=True, exist_ok=True)
    paths = [shard_dir / ("input-%02d.jsonl" % i) for i in range(shards)]
    handles = [p.open("w", encoding="utf-8", newline="\n") for p in paths]
    try:
        with input_path.open(encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    handles[shard_of(_call_id_of(line), shards)].write(line if line.endswith("\n") else line + "\n")
    finally:
        for h in handles:
            h.close()
    return paths


def audit_shard(args) -> dict:
    """Worker entry point. Pure function of its shard file -> deterministic output."""
    shard, input_path, output_path, audit_key = args
    auditor = Auditor(audit_key)
    chain = HashChain(genesis_for(shard))
    counts = {"allow": 0, "escalate": 0, "block": 0, "duplicate": 0,
              "calls_compliant": 0, "calls_violation": 0}
    latencies: List[int] = []
    perf = time.perf_counter_ns

    def emit(out, events):
        for event in events:
            kind = event["type"]
            if kind == "turn":
                counts[event["action"]] += 1
            elif kind == "duplicate":
                counts["duplicate"] += 1
            else:
                counts["calls_" + event["verdict"]] += 1
            out.write(canonical(chain.append(event)) + "\n")

    with Path(input_path).open(encoding="utf-8") as f, \
            Path(output_path).open("w", encoding="utf-8", newline="\n") as out:
        for line_no, line in enumerate(f, 1):
            t0 = perf()
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                record = None
            events = auditor.submit(record, line=line_no)
            latencies.append(perf() - t0)
            emit(out, events)
        emit(out, auditor.flush())
    return {"shard": shard, "file": Path(output_path).name, "genesis": chain.genesis,
            "head": chain.head, "count": chain.count, "counts": counts, "latencies_ns": latencies}


def run_audit(input_path: Path, out_dir: Path, workers: int, audit_key: bytes) -> dict:
    workers = max(1, workers)
    audit_dir = out_dir / "audit"
    audit_dir.mkdir(parents=True, exist_ok=True)
    for stale in audit_dir.glob("*.jsonl"):
        stale.unlink()
    t0 = time.perf_counter()
    inputs = partition(input_path, out_dir / "shards", workers)
    t_route = time.perf_counter() - t0
    jobs = [(i, str(p), str(audit_dir / ("shard-%02d.jsonl" % i)), audit_key) for i, p in enumerate(inputs)]
    t1 = time.perf_counter()
    if workers == 1:
        results = [audit_shard(jobs[0])]
    else:
        with get_context("spawn").Pool(workers) as pool:
            results = pool.map(audit_shard, jobs)
    t_audit = time.perf_counter() - t1

    latencies = sorted(x for r in results for x in r.pop("latencies_ns"))
    totals: dict = {}
    for r in results:
        for k, v in r["counts"].items():
            totals[k] = totals.get(k, 0) + v
    manifest = {"policy_version": POLICY_VERSION, "policy_fingerprint": policy_fingerprint(),
                "shards": [{k: r[k] for k in ("shard", "file", "genesis", "head", "count", "counts")}
                           for r in results]}
    (audit_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    turns = totals["allow"] + totals["escalate"] + totals["block"]

    def pct(p: float) -> Optional[float]:
        if not latencies:
            return None
        return round(latencies[min(len(latencies) - 1, int(p * (len(latencies) - 1)))] / 1e6, 4)

    return {"workers": workers, "records_in": len(latencies), "turn_decisions": turns,
            "counts": totals, "route_seconds": round(t_route, 3), "audit_seconds": round(t_audit, 3),
            "records_per_second": round(len(latencies) / t_audit, 1) if t_audit else None,
            "latency_ms": {"p50": pct(0.50), "p95": pct(0.95), "p99": pct(0.99), "p999": pct(0.999),
                           "max": pct(1.0)},
            "manifest": (audit_dir / "manifest.json").relative_to(out_dir).as_posix()}


def default_workers() -> int:
    """CPUs this process may actually use (respects container cpusets), capped at 8."""
    try:
        usable = len(os.sched_getaffinity(0))   # Linux / Docker
    except AttributeError:
        usable = os.cpu_count() or 1            # Windows / macOS
    return max(1, min(8, usable))
