**Submission Header:** Problem 4 – AI Voice Agent Safety & Invariant Verification

**Candidate Name:** Ved Somesh Lawand

**Institution & Roll Identifier:** VIT Vellore | 23BDS0141

**GitHub Repository Link:** https://github.com/Ved0705/yubi-challenge-voice-agent-safety-auditor

**Target Commit Hash:** `bd9c1cd64202053ab272ac047552e3733e08fadc`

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
82 tests, also run inside `docker build`:
- Totality; malformed/oversize input **fails closed**.
- Determinism; **exactly-once** decisions under replay; conflicting/late turns block.
- **Monotonic safety**: appending a violation never lowers severity (0/40,000 fuzz failures).
- **Privacy**: raw text never logged; no ≥4-digit run reaches the log; digests are HMACs. Real-data audits refuse to start without a ≥32-byte `YUBI_AUDIT_KEY`; no silent fallback.
- **Partition equivalence**: 1 vs N workers identical.
- Tamper evidence: edit, reorder, deletion, truncation, re-hashed forgery.
- Bounded memory per worker and per call; quality floor on an unseen seed.
Edge cases: negated guarantees, OTP warnings, masked cards, Luhn-valid references, out-of-order turns.

## 6. Empirical Benchmarks & Performance Metrics
Batch benchmark (input partitioned first), not live ingest; generated data is synthetic.
- **100k calls** (524,910 records; Docker, 12 CPUs, 8 workers, seed 20261206): generate 9.8 s, route 1.1 s, **audit 21.2 s** (24,729 records/s), verify 7.3 s, evaluate 6.8 s; total 46.5 s. Latency p50/p99/p99.9 = **0.24/0.66/5.5 ms**. Unsafe turns precision 1.000, recall 0.868; malformed lines blocked; chains verified.
- **Five seeds** × 20k calls: recall **0.870 ± 0.002** (95% CI 0.867–0.873); QA interval covered the true miss rate 5/5.
- QA sample: miss rate **2.11% (Wilson CI 1.84–2.42%)**; true 1.99%.
- **Hand-labelled sets** (policy-based, one author). Pre-change 80-turn development set: **R 0.796**; P006 0.60, P011 0.50, missing "I don't want to live anymore". On a 40-turn set frozen *before* widening both lexicons: recall **0.458 → 0.875**, P006 0.11 → 0.89, P011 0.43 → 0.86, zero false positives. Romanised Hinglish (P002/P003/P006/P011): frozen 52-turn set, recall **0.10 → 0.81**, no false positives; Devanagari unhandled.
Synthetic precision is optimistic; details in README.

## 7. Trade-Off Analysis & Scalability Limits
- Rules vs. ML: explainable, cheap, recall bounded by lexicon; remedy: LLM second tier on sampled turns.
- Log stores keyed digests, not text: privacy over replayability.
- At 10× (1M calls/day ≈ 12 calls/s) CPU keeps ~400× headroom; bottlenecks become the single-file router and local-disk audit writes. Remediation: Kafka keyed by `call_id` (partition = shard), state in RocksDB, chain heads anchored hourly to WORM storage.

## 8. AI Assistance Audit Log
Tools: OpenAI Codex (first draft); Claude Code (Claude Opus 5.5) for redesign, implementation and review. All output was reviewed and tested by me.
1. **Overfitted benchmark:** the draft generated data from the rules' own phrases (100% by construction) and blocked "returns are *not* guaranteed". Fix: independent generator; negation scoping.
2. **Placeholder bug:** AI wrote `len(set(digits)) <= 2` to skip dummy numbers, silently ignoring test card 4111 1111 1111 1111. A unit test caught it.
3. **Sentence-boundary leak:** the acronym collapser ("o t p" → "otp") also joined "…e. I am a real person", hiding a violation. The monotonic fuzz test found it.
4. **Checksum base rate:** Verhoeff alone flagged ~10% of 12-digit transaction IDs as Aadhaar. Fix: require context.
