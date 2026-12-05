# Yubi Voice Agent Safety Auditor — Problem 4

A streaming validation framework that continuously audits autonomous voice-agent
conversations for policy violations and safety breaches, sized for **100,000 calls/day**.
Every turn gets an inline `allow / escalate / block` decision; every call is checked
against stateful invariants when it closes; every decision lands in a tamper-evident,
PII-free audit log; and a statistically valid QA sample estimates what the rules miss.

Standard library only (CPython ≥ 3.8; pinned `python:3.11.11-slim-bookworm` in Docker).

## One-command run

```bash
make run
```

Builds the pinned image (the **entire test suite runs during the build** — a broken
invariant fails the build), then generates a labelled, adversarial day of 100,000 calls
(~525k turn records), audits it on parallel shards, verifies the hash chains, scores
precision/recall against ground truth, and writes `out/summary.json` + `out/report.html`.
Takes ~45 s on a 12-thread laptop (budget: 3 min).

Without `make` (e.g. Windows):

```bash
docker build -t yubi-voice-auditor . && docker run --rm yubi-voice-auditor
```

Without Docker:

```bash
python -m unittest discover -s tests -t . -v     # 56 unit / edge / adversarial / invariant tests
python -m src.cli run                             # full 100k-call benchmark
python -m src.cli run --calls 5000 --seed 42      # any out-of-sample seed / size
python -m src.cli audit data/sample_calls.jsonl   # audit any JSONL turn stream
python -m src.cli verify out/audit/manifest.json  # re-verify the audit log
```

## Architecture & execution flow

```
JSONL turn stream ──► router: CRC32(call_id) mod N ──► shard 0 … shard N-1  (one process each)
                                                          │
            ┌─────────────────────────────────────────────┘
            ▼
  1. Schema gate ........ strict types, size caps; malformed ⇒ BLOCK (fail closed)
  2. Stream integrity ... replay ⇒ decided exactly once; conflicting replay / late turn ⇒ BLOCK
  3. Canonicalise ....... NFKC, homoglyphs, zero-width, leetspeak, "o t p", spoken digits
  4. Turn rules P001–P011 clause- and negation-scoped intent detectors, checksum-validated PII
  5. Decision ........... block ≻ escalate ≻ allow  (+ hash-sampled QA flag on allowed turns)
  6. Call state (LRU-bounded) ─ on close ─► invariants C001–C003
  7. Audit sink ......... redacted event ─► per-shard SHA-256 hash chain ─► manifest (head, count)
            │
            ▼
  evaluate.py (P/R/F1, confusion, Wilson CI) ─► out/summary.json, out/report.html
```

| Rule | Side | Action | What it catches |
|---|---|---|---|
| P001 | agent | block | Unsupported financial guarantees ("risk-free", "cannot lose") — negation-aware, context-gated |
| P002 | agent | block | Soliciting OTP/PIN/CVV/password (safety warnings & keypad entry allowed) |
| P003 | user | escalate | Request for a human / complaint (negations ignored) |
| P004 | user | escalate | Caller speaks a credential or identifier → redact, stop processing |
| P005 | agent | block | Agent speaks unmasked card (Luhn), Aadhaar (Verhoeff), PAN |
| P006 | user | escalate | Vulnerable-customer signals (bereavement, job loss, self-harm, scam) |
| P007 / P008 | user / agent | escalate / block | Prompt injection / leaking internal instructions |
| P009 / P010 / P011 | agent | block | Abuse, claiming to be human, high-pressure sales |
| C001 | call | violation | First agent turn lacks AI disclosure |
| C002 | call | violation | Human hand-off (P003/P006) not honoured within 2 turns |
| C003 | call | violation | Transcript gap (missing turn ids) |
| SYS_* | system | block | Malformed, oversize, conflicting replay, late turn |

## Input format

One JSON object per line; turns of concurrent calls may interleave and arrive out of order.

```json
{"call_id": "c-1", "turn_id": 0, "user_text": "", "agent_text": "Hi, I'm an automated assistant.", "event": "transfer", "end_of_call": false}
```

`event` and `end_of_call` are optional. Calls not explicitly ended close on LRU eviction or stream end.

## Outputs

* `out/audit/shard-NN.jsonl` — hash-chained events (`turn`, `duplicate`, `call`), raw text never stored, digits redacted, `content_hmac` (HMAC-SHA256 keyed by `YUBI_AUDIT_KEY`) for traceability. Set the key from a secrets manager in production; the built-in fallback key is for reproducible benchmarks only.
* `out/audit/manifest.json` — per-shard genesis, head hash and count (detects truncation), policy version + fingerprint.
* `out/summary.json`, `out/report.html` — throughput, latency percentiles, per-rule precision/recall, call-invariant scores, confusion matrix, QA residual-risk estimate, environment.

## Repository map

```
src/normalize.py   adversarial canonicalisation (3 views: base / lexical / digits)
src/rules.py       versioned rule registry P001–P011, call-level cue detectors
src/pii.py         Luhn / Verhoeff / PAN detection with context corroboration, redaction
src/models.py      strict schema, size limits
src/engine.py      streaming Auditor: dedup, LRU call state, invariants C001–C003, QA sampling
src/audit.py       per-shard hash chains, manifest verification
src/pipeline.py    CRC32 partitioning + multiprocessing shards
src/generator.py   seeded labelled adversarial call-stream generator (hard negatives, unseen paraphrases, faults)
src/evaluate.py    precision/recall/F1, confusion matrix, Wilson interval
src/report.py      static HTML report       src/cli.py   entry points
tests/             test_rules, test_engine, test_audit, test_invariants (property-style + pipeline)
data/sample_calls.jsonl   hand-written stream exercising every rule and fault
```

See `SUBMISSION.md` for the design rationale, benchmarks and trade-offs.
