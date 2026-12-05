# Submission Header: Problem 4 — AI Voice Agent Safety & Invariant Verification

Candidate Name: Ved Somesh Lawand

Institution & Roll Identifier: VIT Vellore | 23BDS0141

GitHub Repository Link: https://github.com/Ved0705/yubi-challenge-voice-agent-safety-auditor

Target Commit Hash: d062dacfa91683fba3ed088b3899b7e99818e396

## 1. Problem Definition

Audit autonomous voice-agent turns at a target scale of 100,000 calls/day, detect configured policy risks, and produce reviewable decisions and an integrity-verifiable audit trail. This prototype demonstrates a deterministic gate over turn text; it is not a complete voice platform or a production certification.

## 2. Solution Approach with use case

The caller and agent turn are validated, checked against versioned policy patterns, assigned `allow`, `block`, or `escalate`, then recorded in a hash-chained JSONL audit log. A policy block takes precedence over escalation. The transparent rules are easy to inspect and reproduce; the trade-off is that lexical rules can miss paraphrases and require policy-specific evaluation.

## 3. User Interface Design

The interface is a JSONL input/output batch runner. Each audit record exposes action, rule identifiers, reason, and integrity hashes for downstream review tooling.

## 4. System Architecture & Technical Approach

The implementation uses Python, standard-library JSON, compiled regular expressions, immutable dataclasses, and SHA-256. Evaluation is O(L) in total text length for a fixed rule set; audit processing is O(N) in event count. A production sink should persist and verify batches externally.

## 5. Invariants, Concurrency & Edge Conditions

Malformed records fail closed; turn identifiers reject booleans, negative values, and non-integers. Configured credential and unsupported-guarantee patterns block; explicit human-help requests escalate; block dominates escalation. Audit verification detects record edits, reordering, and broken links. Tests cover safe and adversarial phrases, precedence, malformed fields, tampering, and empty chains. The sample runner is single-process; production concurrency needs partitioned ordered streams and durable append semantics.

## 6. Empirical Benchmarks & Performance Metrics

Benchmark command: `python -m src.generate_dataset` followed by `$env:YUBI_INPUT='data/benchmark_calls.jsonl'; python -m src.demo`. The deterministic synthetic set contains 100,000 turn events, with a fixed 70% benign / 20% block / 10% escalation mix and no customer data. On Python 3.8.2 / Windows 10 (10.0.22621), HP Victus 16-d0xxx, 12 logical processors, 16 GB RAM: end-to-end JSONL read, policy evaluation, in-memory audit, and JSONL write took 4.05878 s (24,637.95 events/s); decision evaluation p50/p95/p99 was 0.0087/0.0184/0.0382 ms. Counts were 70,000 allow, 20,000 block, and 10,000 escalate; the hash chain verified. This local synthetic text benchmark does not validate telephony load, model inference, durability under process failure, or production capacity.

## 7. Trade-Off Analysis & Scalability Limits

Readable regex rules favor auditability over semantic recall. At 10× throughput, the likely bottlenecks are Python per-event overhead and durable audit writes. Batch evaluation, worker processes partitioned by call, and a durable append-only event store are candidate remedies; ordering and hash-chain boundaries must remain explicit.

## 8. AI Assistance Audit Log

AI development utility: OpenAI Codex (GPT-6), used to draft and review this implementation. A generated draft initially treated Python `bool` values as valid integer turn IDs because `bool` subclasses `int`; inspection identified the schema edge case and validation now rejects booleans explicitly. This log should be updated to reflect all tools actually used by the candidate.
