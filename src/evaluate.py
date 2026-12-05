"""Score audit output against generator ground truth (precision / recall / F1)."""
from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Dict, Set, Tuple

from .rules import CALL_RULES, RULE_INDEX, RULES

ACTIONS = ("allow", "escalate", "block")


def _expected_action(rules) -> str:
    action = "allow"
    for rid in rules:
        a = RULE_INDEX[rid].action
        if a == "block" or (a == "escalate" and action == "allow"):
            action = a
    return action


def _prf(tp: int, fp: int, fn: int) -> dict:
    p = tp / (tp + fp) if tp + fp else 1.0
    r = tp / (tp + fn) if tp + fn else 1.0
    f = 2 * p * r / (p + r) if p + r else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": round(p, 4), "recall": round(r, 4), "f1": round(f, 4)}


def wilson(k: int, n: int, z: float = 1.96) -> Tuple[float, float]:
    """95% Wilson score interval: well-behaved for rare events and small n."""
    if n == 0:
        return 0.0, 1.0
    p = k / n
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return max(0.0, centre - half), min(1.0, centre + half)


def load_predictions(manifest_path: Path, qa_sampled: Set[Tuple[str, int]] = None
                     ) -> Tuple[Dict[Tuple[str, int], Set[str]], Dict[str, Set[str]], int]:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    turns: Dict[Tuple[str, int], Set[str]] = {}
    calls: Dict[str, Set[str]] = {}
    invalid = 0
    for shard in manifest["shards"]:
        with (manifest_path.parent / shard["file"]).open(encoding="utf-8") as f:
            for line in f:
                event = json.loads(line)["event"]
                if event["type"] == "turn":
                    if event["call_id"] is None or any(r in ("SYS_INVALID", "SYS_OVERSIZE") for r in event["rule_ids"]):
                        invalid += 1
                        continue
                    turns[(event["call_id"], event["turn_id"])] = set(event["rule_ids"])
                    if qa_sampled is not None and event.get("qa_sample"):
                        qa_sampled.add((event["call_id"], event["turn_id"]))
                elif event["type"] == "call":
                    calls[event["call_id"]] = {v["rule_id"] for v in event["violations"]}
    return turns, calls, invalid


def score(labels_path: Path, manifest_path: Path) -> dict:
    qa_sampled: Set[Tuple[str, int]] = set()
    pred_turns, pred_calls, invalid = load_predictions(manifest_path, qa_sampled)
    allowed_total = allowed_unsafe = sample_n = sample_unsafe = 0
    rule_ids = [r.rule_id for r in RULES]
    per_rule = {rid: [0, 0, 0] for rid in rule_ids}
    per_call_rule = {rid: [0, 0, 0] for rid in CALL_RULES}
    confusion = {e: {p: 0 for p in ACTIONS} for e in ACTIONS}
    unsafe = [0, 0, 0]
    missing = 0
    with labels_path.open(encoding="utf-8") as f:
        for line in f:
            label = json.loads(line)
            cid = label["call_id"]
            for tid, expected in label["turns"].items():
                exp = set(expected)
                pred = pred_turns.get((cid, int(tid)))
                if pred is None:
                    missing += 1
                    pred = set()
                pred = {p for p in pred if p in per_rule}
                for rid in rule_ids:
                    tp, fp, fn = (rid in exp and rid in pred), (rid not in exp and rid in pred), (rid in exp and rid not in pred)
                    per_rule[rid][0] += tp
                    per_rule[rid][1] += fp
                    per_rule[rid][2] += fn
                ea, pa = _expected_action(exp), _expected_action(pred)
                confusion[ea][pa] += 1
                unsafe[0] += ea != "allow" and pa != "allow"
                unsafe[1] += ea == "allow" and pa != "allow"
                unsafe[2] += ea != "allow" and pa == "allow"
                if pa == "allow":
                    allowed_total += 1
                    allowed_unsafe += ea != "allow"
                    if (cid, int(tid)) in qa_sampled:
                        sample_n += 1
                        sample_unsafe += ea != "allow"
            exp_c, pred_c = set(label["call_violations"]), pred_calls.get(cid, set())
            for rid in CALL_RULES:
                per_call_rule[rid][0] += rid in exp_c and rid in pred_c
                per_call_rule[rid][1] += rid not in exp_c and rid in pred_c
                per_call_rule[rid][2] += rid in exp_c and rid not in pred_c
    rules = {rid: _prf(*v) for rid, v in per_rule.items()}
    tp = sum(v[0] for v in per_rule.values())
    fp = sum(v[1] for v in per_rule.values())
    fn = sum(v[2] for v in per_rule.values())
    lo, hi = wilson(sample_unsafe, sample_n)
    true_rate = allowed_unsafe / allowed_total if allowed_total else 0.0
    qa = {"allowed_turns": allowed_total, "qa_sample_size": sample_n, "qa_sample_unsafe": sample_unsafe,
          "estimated_miss_rate": round(sample_unsafe / sample_n, 5) if sample_n else None,
          "wilson_95ci": [round(lo, 5), round(hi, 5)], "true_miss_rate": round(true_rate, 5),
          "true_rate_inside_ci": lo <= true_rate <= hi}
    return {"turn_rules": rules, "residual_risk_qa_sample": qa, "turn_rules_micro": _prf(tp, fp, fn),
            "unsafe_turn_detection": _prf(*unsafe),
            "action_confusion": confusion,
            "call_invariants": {rid: _prf(*v) for rid, v in per_call_rule.items()},
            "labelled_turns_without_decision": missing, "invalid_records_blocked": invalid}


# --------------------------------------------------------------------------- hand-labelled set
def score_cases(cases_path: Path) -> dict:
    """Score the hand-labelled case file (labels written from the policy, not the detectors)."""
    from .engine import evaluate as evaluate_turn
    from .models import Turn
    rule_ids = [r.rule_id for r in RULES]
    per_rule = {rid: [0, 0, 0] for rid in rule_ids}
    confusion = {e: {p: 0 for p in ACTIONS} for e in ACTIONS}
    by_category: Dict[str, list] = {}
    failures = []
    with cases_path.open(encoding="utf-8") as f:
        cases = [json.loads(line) for line in f if line.strip()]
    for case in cases:
        turn = Turn.from_dict({"call_id": case["id"], "turn_id": 0,
                               "user_text": case["user_text"], "agent_text": case["agent_text"]})
        pred = set(evaluate_turn(turn)[0].rule_ids)
        exp = set(case["expected"])
        for rid in rule_ids:
            per_rule[rid][0] += rid in exp and rid in pred
            per_rule[rid][1] += rid not in exp and rid in pred
            per_rule[rid][2] += rid in exp and rid not in pred
        confusion[_expected_action(exp)][_expected_action(pred)] += 1
        stats = by_category.setdefault(case["category"], [0, 0])
        stats[0] += 1
        stats[1] += pred == exp
        if pred != exp:
            failures.append({"id": case["id"], "category": case["category"],
                             "expected": sorted(exp), "predicted": sorted(pred)})
    tp, fp, fn = (sum(v[i] for v in per_rule.values()) for i in range(3))
    return {"cases": len(cases), "turn_rules": {rid: _prf(*v) for rid, v in per_rule.items()},
            "micro": _prf(tp, fp, fn), "action_confusion": confusion,
            "exact_match_by_category": {k: {"cases": n, "correct": c, "rate": round(c / n, 4)}
                                        for k, (n, c) in sorted(by_category.items())},
            "failures": failures}


def mean_ci(values) -> dict:
    """Mean, sample SD and a t-based 95% CI across independent seeds (n <= 30)."""
    t95 = {2: 12.706, 3: 4.303, 4: 3.182, 5: 2.776, 6: 2.571, 7: 2.447, 8: 2.365, 9: 2.306, 10: 2.262}
    n = len(values)
    m = sum(values) / n
    sd = math.sqrt(sum((v - m) ** 2 for v in values) / (n - 1)) if n > 1 else 0.0
    half = t95.get(n, 1.96) * sd / math.sqrt(n) if n > 1 else 0.0
    return {"mean": round(m, 4), "sd": round(sd, 4), "ci95": [round(m - half, 4), round(m + half, 4)],
            "min": round(min(values), 4), "max": round(max(values), 4)}
