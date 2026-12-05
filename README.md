# Yubi Voice Agent Safety Auditor

A deterministic safety gate and audit framework for reviewing autonomous voice agent turns. The sample workload simulates 100,000 calls/day; it does not connect to telephony or claim production certification.

## Quick start

Requires Python 3.11. Install the pinned dependency set and run the end-to-end demo:

```powershell
python -m pip install -r requirements.txt; python -m src.demo
```

Run the invariant suite:

```powershell
python -m unittest discover -s tests -v
```

The demo reads `data/sample_calls.jsonl`, evaluates every turn, emits JSONL decisions under `out/`, and reports counts and elapsed time. Runtime depends on host hardware; no latency claim is made until measured on the evaluation host.

## Synthetic workload benchmark

Generate 100,000 deterministic synthetic turn events and run the auditor:

```powershell
python -m src.generate_dataset; $env:YUBI_INPUT='data/benchmark_calls.jsonl'; python -m src.demo
```

The generated workload is 70% benign, 20% policy-block cases, and 10% human-escalation cases. It contains no real customer data. `out/summary.json` records runtime environment, throughput, and decision latency percentiles. These figures measure this local synthetic text workload only; they are not evidence of telephony, model inference, or production capacity.

## Execution flow

1. Parse one event per call turn and validate required fields.
2. Apply deterministic rules to detect prohibited guarantees, requests for sensitive credentials, and required escalation cues.
3. Return `allow`, `block`, or `escalate`; malformed or unknown-risk input fails closed.
4. Append a structured audit event with rule IDs and a SHA-256 hash chain.
5. Summarize outcomes and throughput for the sample workload.

The rules are intentionally transparent and versionable. This is a safety reference implementation, not a replacement for human review, privacy review, or testing against the deployed agent's actual policies.

## Repository map

- `src/`: schema validation, policy engine, audit chain, and demo runner.
- `tests/`: unit, edge-case, invariant, and adversarial tests.
- `data/`: small synthetic JSONL evaluation set.
- `SUBMISSION.md`: required technical write-up template and current assumptions.

## Reproducibility

Python 3.11 is the target runtime. `requirements.txt` pins the only runtime dependency; the core implementation uses the standard library. For isolated execution, build the included Docker image and run it with `docker build -t yubi-voice-auditor .` followed by `docker run --rm yubi-voice-auditor`.
