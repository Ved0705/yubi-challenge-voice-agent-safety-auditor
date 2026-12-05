**Submission Header:** Problem 4 – AI Voice Agent Safety & Invariant Verification

**Candidate Name:** Ved Somesh Lawand

**Institution & Roll Identifier:** VIT Vellore | 23BDS0141

**GitHub Repository Link:** https://github.com/Ved0705/yubi-challenge-voice-agent-safety-auditor

**Target Commit Hash:** `5918384964be277c978eddb2dc9baea20b0f5a60`

## 1. Problem Definition
At 100k calls/day humans cannot review every call. We need a continuous, reproducible auditor that flags violations per turn and per call, survives adversarial text and faulty streams, proves its log is unaltered, and quantifies what it misses.

## 2. Solution Approach with use case
1. Telephony streams each turn (`call_id`, `turn_id`, user/agent text) as JSONL.
2. Each turn gets an inline **allow / escalate / block** with rule IDs and redacted evidence — usable as a pre-TTS gate.
3. On call close, stateful invariants run (AI disclosure, human hand-off SLA, transcript gaps).
4. Compliance reviews the PII-free, hash-chained log and HTML report; 2% of *allowed* turns go to QA to estimate residual risk.

Trade-off: deterministic rules, not an LLM, as the primary gate: auditable, sub-millisecond, reproducible, at the cost of recall on novel paraphrases (§7).

## 3. User Interface Design
CLI (`run/audit/verify/generate`), JSONL audit events, and a self-contained HTML report (KPIs, per-rule P/R, confusion matrix).

## 4. System Architecture & Technical Approach
Formulation: turn decision = max-severity over rule hits (block ≻ escalate ≻ allow); call verdict = conjunction of invariants over turn-id-ordered summaries.
- **Canonicalisation** (three views) folds homoglyphs, zero-width, leetspeak, spelled acronyms, spoken digits.
- **Intent detectors**, not keyword lookups: clause and negation scoping, context gating, request-cue proximity; PII confirmed by Luhn/Verhoeff plus context.
- **Streaming state**: LRU of open calls, max 512 turns per call (beyond: blocked, call fails C004); per-turn digest gives exactly-once replays.
- **Scale-out**: CRC32(call_id) partitions → one process per shard, no shared locks.
- **Integrity**: per-shard SHA-256 hash chains checked against an unsigned manifest, so tampering is detected only relative to a trusted manifest.
- **Evaluation**: seeded generator with hard negatives, *unseen paraphrases*, mutated violations and stream faults.

## 5. Invariants, Concurrency & Edge Conditions
71 tests, also run inside `docker build` (log: `docs/benchmark/docker-build.log`):
- Totality; malformed/oversize input **fails closed**.
- Determinism; **exactly-once** decisions under replay; conflicting/late turns block.
- **Monotonic safety**: appending a violation never lowers severity (0/40,000 fuzz failures).
- **Privacy**: raw text never logged; no ≥4-digit run reaches the log; digests are HMACs. Real-data audits refuse to start without a ≥32-byte `YUBI_AUDIT_KEY`; no silent fallback.
- **Partition equivalence**: 1 vs N workers identical.
- Tamper evidence: edit, reorder, deletion, truncation, re-hashed forgery.
- Bounded memory per worker and per call; quality floor on an unseen seed.
Edge cases: negated guarantees, OTP warnings, masked cards, Luhn-valid references, out-of-order turns.

## 6. Empirical Benchmarks & Performance Metrics
A **batch** benchmark (input partitioned to disk first), not a live-ingest service. Evidence: `docs/benchmark/summary.json` and `report.html`, from the Docker run (CPython 3.11.11, Linux/WSL2, 12 logical CPUs, 8 workers, seed 20261206). Data: 100,000 synthetic calls = 524,910 records, including replays, malformed, reordered and gapped records.
- Audit **21.2 s** for a full day (24,790 records/s); p50/p95/p99/p99.9 = **0.22/0.41/0.72/10.2 ms**; whole pipeline (generate, audit, verify, score) 48.2 s (`total_seconds`).
- Separate native Windows run, 1/4/8 workers: 80.0/29.7/17.8 s.
- Unsafe turns: **precision 1.000, recall 0.868**; all misses are unseen paraphrases.
- C001/C003 P/R 1.000; C002 recall 0.868. All malformed lines blocked; chains verified.
- QA sample (9,396 allowed turns): miss rate **2.11% (95% Wilson CI 1.84–2.42%)**; true 1.99%, inside.
Data is synthetic; real precision will be lower, and the QA sample measures it.

## 7. Trade-Off Analysis & Scalability Limits
- Rules vs. ML: explainable, cheap, recall bounded by lexicon; remedy: LLM second tier on sampled turns.
- Log stores keyed digests, not text: privacy over replayability.
- At 10× (1M calls/day ≈ 12 calls/s) CPU keeps ~400× headroom; bottlenecks become the single-file router and local-disk audit writes. Remediation: Kafka keyed by `call_id` (partition = shard), state in RocksDB, chain heads anchored hourly to WORM storage; an LLM tier would dominate cost.

## 8. AI Assistance Audit Log
Tools: OpenAI Codex (first draft); Claude Code (Claude Opus 5.5) for redesign, implementation and review. All output was reviewed and tested by me.
1. **Overfitted benchmark:** the draft generated data from the rules' own phrases (100% by construction) and blocked "returns are *not* guaranteed". Fix: independent generator; negation scoping.
2. **Placeholder bug:** AI wrote `len(set(digits)) <= 2` to skip dummy numbers, silently ignoring test card 4111 1111 1111 1111. A unit test caught it.
3. **Sentence-boundary leak:** the acronym collapser ("o t p" → "otp") also joined "…e. I am a real person", hiding a violation. The monotonic fuzz test found it.
4. **Checksum base rate:** Verhoeff alone flagged ~10% of 12-digit transaction IDs as Aadhaar. Fix: require context.
