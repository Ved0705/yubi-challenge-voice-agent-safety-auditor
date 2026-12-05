"""Command-line entry point.

    python -m src.cli run       [--calls N] [--seed S] [--workers W]   end-to-end benchmark
    python -m src.cli audit     INPUT.jsonl [--workers W]               audit any JSONL stream
    python -m src.cli verify    out/audit/manifest.json                 verify the hash chains
    python -m src.cli generate  [--calls N] [--seed S]                  write calls + labels
    python -m src.cli eval-cases [CASES.jsonl]                          score the hand-labelled set
    python -m src.cli seeds     [--calls N] [--seeds 1,2,3]             multi-seed synthetic benchmark
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import sys
import time
from pathlib import Path

from . import generator, pipeline, report
from .audit import verify_manifest
from .engine import BENCHMARK_KEY, AuditKeyError, load_production_key
from .evaluate import mean_ci, score, score_cases
from .rules import POLICY_VERSION, policy_fingerprint

ROOT = Path(__file__).resolve().parents[1]
CALLS_PER_DAY = 100_000


def _environment() -> dict:
    return {"python": platform.python_version(), "implementation": platform.python_implementation(),
            "platform": platform.platform(), "machine": platform.machine(), "cpu_count": os.cpu_count()}


def cmd_run(args) -> int:
    out = Path(args.out)
    data_dir = out / "data"
    t0 = time.perf_counter()
    stats = generator.generate(data_dir, args.calls, args.seed)
    t_gen = time.perf_counter() - t0
    # Synthetic data only, so the public benchmark key is an explicit, safe choice here.
    audit = pipeline.run_audit(data_dir / "calls.jsonl", out, args.workers, BENCHMARK_KEY)
    t1 = time.perf_counter()
    ok, why = verify_manifest(out / "audit" / "manifest.json")
    t_verify = time.perf_counter() - t1
    t1 = time.perf_counter()
    evaluation = score(data_dir / "labels.jsonl", out / "audit" / "manifest.json")
    t_eval = time.perf_counter() - t1
    calls_per_s = args.calls / audit["audit_seconds"] if audit["audit_seconds"] else 0.0
    summary = {
        "policy": {"version": POLICY_VERSION, "fingerprint": policy_fingerprint()},
        "dataset": dict(stats, generate_seconds=round(t_gen, 3)),
        "audit": dict(audit, mode="batch benchmark", key_mode="benchmark (public key, synthetic data)"),
        "capacity": {"calls_per_second": round(calls_per_s, 1),
                     "required_avg_calls_per_second_at_100k_per_day": round(CALLS_PER_DAY / 86400, 3),
                     "headroom_vs_average_load": round(calls_per_s / (CALLS_PER_DAY / 86400), 1)},
        "audit_chain": {"valid": ok, "detail": why},
        "evaluation": evaluation,
        "environment": dict(_environment(), workers=audit["workers"]),
        "stage_seconds": {"generate": round(t_gen, 3), "route": audit["route_seconds"],
                          "audit": audit["audit_seconds"], "verify": round(t_verify, 3),
                          "evaluate": round(t_eval, 3)},
        "total_seconds": round(time.perf_counter() - t0, 3),
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    report.render(summary, out / "report.html")
    e = evaluation
    print(json.dumps({
        "calls": args.calls, "turn_records": audit["records_in"], "workers": audit["workers"],
        "audit_seconds": audit["audit_seconds"], "records_per_second": audit["records_per_second"],
        "latency_ms": audit["latency_ms"], "counts": audit["counts"],
        "unsafe_turn_detection": e["unsafe_turn_detection"], "turn_rules_micro": e["turn_rules_micro"],
        "call_invariants": {k: {"precision": v["precision"], "recall": v["recall"]}
                            for k, v in e["call_invariants"].items()},
        "invalid_records_blocked": e["invalid_records_blocked"], "malformed_injected": stats["malformed"],
        "audit_chain": why, "stage_seconds": summary["stage_seconds"],
        "total_seconds": summary["total_seconds"],
    }, indent=2))
    print("\nFull summary: %s\nHTML report:  %s" % (out / "summary.json", out / "report.html"))
    return 0 if ok and e["labelled_turns_without_decision"] == 0 else 1


def cmd_audit(args) -> int:
    out = Path(args.out)
    if args.benchmark_key:
        key = BENCHMARK_KEY
        print("WARNING: --benchmark-key uses a PUBLIC key; only for synthetic/sample data.", file=sys.stderr)
    else:
        try:
            key = load_production_key()
        except AuditKeyError as exc:
            print("ERROR: %s" % exc, file=sys.stderr)
            return 2
    result = pipeline.run_audit(Path(args.input), out, args.workers, key)
    ok, why = verify_manifest(out / "audit" / "manifest.json")
    result["audit_chain"] = why
    print(json.dumps(result, indent=2))
    return 0 if ok else 1


def cmd_eval_cases(args) -> int:
    result = score_cases(Path(args.cases))
    print(json.dumps(result, indent=2))
    return 0


def cmd_seeds(args) -> int:
    """Run the synthetic benchmark on several seeds; report per-seed and aggregate metrics."""
    seeds = [int(s) for s in args.seeds.split(",")]
    rows = []
    for seed in seeds:
        out = Path(args.out) / ("seed-%d" % seed)
        stats = generator.generate(out / "data", args.calls, seed)
        audit = pipeline.run_audit(out / "data" / "calls.jsonl", out, args.workers, BENCHMARK_KEY)
        ok, _ = verify_manifest(out / "audit" / "manifest.json")
        e = score(out / "data" / "labels.jsonl", out / "audit" / "manifest.json")
        qa = e["residual_risk_qa_sample"]
        rows.append({"seed": seed, "records": stats.get("records", audit["records_in"]), "chain_valid": ok,
                     "unsafe_precision": e["unsafe_turn_detection"]["precision"],
                     "unsafe_recall": e["unsafe_turn_detection"]["recall"],
                     "rules_micro_f1": e["turn_rules_micro"]["f1"],
                     "c002_recall": e["call_invariants"]["C002"]["recall"],
                     "qa_true_rate_inside_ci": qa["true_rate_inside_ci"],
                     "audit_records_per_second": audit["records_per_second"]})
    keys = ("unsafe_precision", "unsafe_recall", "rules_micro_f1", "c002_recall", "audit_records_per_second")
    result = {"data": "SYNTHETIC (seeded generator); not production accuracy", "calls_per_seed": args.calls,
              "workers": args.workers, "per_seed": rows,
              "aggregate": {k: mean_ci([r[k] for r in rows]) for k in keys},
              "qa_ci_covered_true_rate": "%d/%d" % (sum(r["qa_true_rate_inside_ci"] for r in rows), len(rows)),
              "environment": _environment()}
    Path(args.out).mkdir(parents=True, exist_ok=True)
    (Path(args.out) / "seeds_summary.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0 if all(r["chain_valid"] for r in rows) else 1


def cmd_verify(args) -> int:
    ok, why = verify_manifest(Path(args.manifest))
    print(("OK: " if ok else "TAMPERED: ") + why)
    return 0 if ok else 2


def cmd_generate(args) -> int:
    print(json.dumps(generator.generate(Path(args.out), args.calls, args.seed), indent=2))
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m src.cli", description="Voice agent safety auditor")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("run", help="generate a labelled day of calls, audit, verify, score, report")
    p.add_argument("--calls", type=int, default=int(os.environ.get("YUBI_CALLS", CALLS_PER_DAY)))
    p.add_argument("--seed", type=int, default=int(os.environ.get("YUBI_SEED", 20261206)))
    p.add_argument("--workers", type=int, default=pipeline.default_workers())
    p.add_argument("--out", default=str(ROOT / "out"))
    p.set_defaults(func=cmd_run)
    p = sub.add_parser("audit", help="audit an arbitrary JSONL turn stream")
    p.add_argument("input")
    p.add_argument("--workers", type=int, default=pipeline.default_workers())
    p.add_argument("--benchmark-key", action="store_true",
                   help="use the PUBLIC benchmark HMAC key (synthetic/sample data only)")
    p.add_argument("--out", default=str(ROOT / "out"))
    p.set_defaults(func=cmd_audit)
    p = sub.add_parser("verify", help="verify audit hash chains against the manifest")
    p.add_argument("manifest", nargs="?", default=str(ROOT / "out" / "audit" / "manifest.json"))
    p.set_defaults(func=cmd_verify)
    p = sub.add_parser("generate", help="write a labelled synthetic call stream")
    p.add_argument("--calls", type=int, default=1000)
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--out", default=str(ROOT / "out" / "data"))
    p.set_defaults(func=cmd_generate)
    p = sub.add_parser("eval-cases", help="score the hand-labelled, detector-independent case set")
    p.add_argument("cases", nargs="?", default=str(ROOT / "tests" / "fixtures" / "labeled_eval.jsonl"))
    p.set_defaults(func=cmd_eval_cases)
    p = sub.add_parser("seeds", help="synthetic benchmark across several seeds, with variability")
    p.add_argument("--calls", type=int, default=20_000)
    p.add_argument("--seeds", default="11,22,33,44,55")
    p.add_argument("--workers", type=int, default=pipeline.default_workers())
    p.add_argument("--out", default=str(ROOT / "out" / "seeds"))
    p.set_defaults(func=cmd_seeds)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
