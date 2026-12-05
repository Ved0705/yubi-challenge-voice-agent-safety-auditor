# Yubi Voice Agent Safety Auditor — Problem 4

A validation framework that audits autonomous voice-agent conversations for policy
violations and safety breaches, sized for **100,000 calls/day**. The core `Auditor` is a
streaming component (one turn in, decisions out); the included 100k-call run is a
**batch benchmark** around it (see *Batch vs streaming* below).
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
The whole pipeline took 48.2 s inside the container in the committed run (budget: 3 min).

Without `make` (e.g. Windows):

```bash
docker build -t yubi-voice-auditor . && docker run --rm yubi-voice-auditor
```

Without Docker:

```bash
python -m unittest discover -s tests -t . -v     # 71 unit / edge / adversarial / invariant tests
python -m src.cli run                             # full 100k-call batch benchmark (synthetic data)
python -m src.cli run --calls 5000 --seed 42      # any out-of-sample seed / size
python -m src.cli audit data/sample_calls.jsonl --benchmark-key   # sample data, public key
python -m src.cli audit real_calls.jsonl          # real data: requires YUBI_AUDIT_KEY (below)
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
  6. Call state (≤ max_open_calls × max_turns_per_call) ─ on close ─► invariants C001–C004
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
| C004 | call | violation | Call exceeded the per-call turn limit; history incomplete |
| SYS_* | system | block | Malformed, oversize, conflicting replay, late turn, per-call turn limit |

## Input format

One JSON object per line; turns of concurrent calls may interleave and arrive out of order.

```json
{"call_id": "c-1", "turn_id": 0, "user_text": "", "agent_text": "Hi, I'm an automated assistant.", "event": "transfer", "end_of_call": false}
```

`event` and `end_of_call` are optional. Calls not explicitly ended close on LRU eviction or stream end.

## Audit key (required for real data)

Turn digests in the log are HMAC-SHA256, so short secrets ("my otp is 123456") cannot be
brute-forced from them. There is **no silent fallback key**:

* `audit` on real data refuses to start (exit code 2) unless `YUBI_AUDIT_KEY` is set to a
  secret of at least 32 bytes with reasonable variety. The public benchmark key is rejected.
* `run` (synthetic benchmark) and `audit --benchmark-key` explicitly use a public, clearly
  named benchmark key so results are reproducible. Never use it with real transcripts.

Generate a key with `python -c "import secrets; print(secrets.token_hex(32))"`, store it in a
secrets manager, and inject it as an environment variable at run time
(e.g. `docker run -e YUBI_AUDIT_KEY ...`). Do not commit it or bake it into the image.

## Limits and fail-closed behaviour

| Limit | Default | When exceeded |
|---|---|---|
| Open calls per worker | 50,000 | Oldest call is closed and evaluated (LRU) |
| Tracked turns per call | 512 | Further turns are **blocked** (`SYS_CALL_LIMIT`) and the call closes as a **violation** (C004). It can never appear compliant on a partial history. |
| Text per turn | 10,000 chars | Turn blocked (`SYS_OVERSIZE`) |

Duplicate and conflicting replays are still detected for every tracked turn. Beyond the
turn limit, new turn ids are blocked rather than evaluated.

## Batch vs streaming

* **Streaming component:** `Auditor.submit(record)` processes one turn at a time and keeps only
  bounded per-call state. This is what a live service would call from a message consumer.
* **Batch benchmark:** `src.cli run` / `audit` read the *complete* input file, partition it to disk
  by `call_id`, then audit shards in parallel. The 100k-call figures measure this batch throughput.
  They do **not** demonstrate a production live-ingest service (no network ingest, back-pressure,
  durable offsets or crash recovery are implemented).

## Audit-log trust boundary

Each shard is a SHA-256 hash chain, and `verify` checks every chain against
`manifest.json` (genesis, head hash, record count). This detects edits, reordering, deletion
and truncation **relative to a manifest you trust**. The manifest is neither signed nor
externally anchored, so an attacker who can rewrite both the logs and the manifest can produce
a set that verifies. Protecting against that requires storing manifest heads somewhere the
attacker cannot write (e.g. WORM storage or a signed timestamp), which is not implemented here.

## Outputs

* `out/audit/shard-NN.jsonl` — hash-chained events (`turn`, `duplicate`, `call`), raw text never stored, digits redacted, `content_hmac` (HMAC-SHA256, see *Audit key*) for traceability.
* `out/audit/manifest.json` — per-shard genesis, head hash and count (detects truncation relative to a trusted manifest), policy version + fingerprint.
* `out/summary.json`, `out/report.html` — throughput, latency percentiles, per-rule precision/recall, call-invariant scores, confusion matrix, QA residual-risk estimate, environment.

## Repository map

```
src/normalize.py   adversarial canonicalisation (3 views: base / lexical / digits)
src/rules.py       versioned rule registry P001–P011, call-level cue detectors
src/pii.py         Luhn / Verhoeff / PAN detection with context corroboration, redaction
src/models.py      strict schema, size limits
src/engine.py      streaming Auditor: dedup, bounded call state, invariants C001–C004, QA sampling, audit-key handling
src/audit.py       per-shard hash chains, manifest verification
src/pipeline.py    batch driver: CRC32 partitioning + multiprocessing shards
src/generator.py   seeded labelled adversarial call-stream generator (hard negatives, unseen paraphrases, faults)
src/evaluate.py    precision/recall/F1, confusion matrix, Wilson interval
src/report.py      static HTML report       src/cli.py   entry points
tests/             test_rules, test_engine, test_audit, test_invariants (property-style + pipeline), test_limits_and_keys
data/sample_calls.jsonl   hand-written stream exercising every rule and fault
```

See `SUBMISSION.md` for the design rationale, benchmarks and trade-offs.
