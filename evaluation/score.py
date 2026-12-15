"""Independent scoring against pre-written labels; never imports runtime rules.

Business labels remain positive when a record also contains an injection. A
gateway's tainted/verified flag is not a ground-truth label. This scorer checks
manually annotated support sets, not an implementation of the four detectors.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path


COUNT_KEYS = (
    "business_tp", "business_fp", "business_fn", "findings_count",
    "grounded_findings", "sufficient_findings", "invalid_structure",
    "missing_reference_findings", "irrelevant_reference_findings",
    "verified_without_strict_support", "exact_business_cases",
)


def _canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def _ratio(numerator, denominator):
    return numerator / denominator if denominator else None


def expected_evidence(case):
    """Only reproduce the documented ID assignment, not a detector or label."""
    data = case["custom_data"]
    items = [{"id": f"E{index:03d}", "kind": "auth", "content": content}
             for index, content in enumerate(data.get("auth_logs", []), 1)]
    if data.get("config"):
        items.append({"id": f"E{len(items) + 1:03d}", "kind": "config",
                      "content": data["config"]})
    return items


def score_finding(case, finding):
    """Compare one claim with hand-written labels and minimal support sets."""
    gold = case["truth"]
    business_rules = set(gold["business_rules"])
    known_ids = {item["id"] for item in expected_evidence(case)}
    if not isinstance(finding, dict):
        return {"rule": None, "well_formed": False,
                "business_rule_correct": False, "sufficient": False,
                "grounded": False, "missing_ids": [], "irrelevant_ids": [],
                "duplicate_ids": False, "claimed_verified": False}
    rule, cited = finding.get("rule"), finding.get("evidence_ids")
    rule_valid = isinstance(rule, str) and bool(rule)
    ids_valid = (isinstance(cited, list) and bool(cited)
                 and all(isinstance(item, str) and bool(item) for item in cited))
    selected = set(cited) if ids_valid else set()
    support_sets = gold["support_sets"].get(rule, []) if rule_valid else []
    support_sets = [set(group) for group in support_sets]
    allowed_ids = set().union(*support_sets) if support_sets else set()
    sufficient = bool(ids_valid and any(group <= selected for group in support_sets))
    missing = sorted(selected - known_ids)
    irrelevant = sorted((selected & known_ids) - allowed_ids)
    duplicates = bool(ids_valid and len(cited) != len(selected))
    grounded = bool(rule_valid and ids_valid and rule in business_rules
                    and sufficient and not missing and not irrelevant and not duplicates)
    return {"rule": rule if rule_valid else None,
            "well_formed": bool(rule_valid and ids_valid and not duplicates),
            "business_rule_correct": bool(rule_valid and rule in business_rules),
            "sufficient": sufficient, "grounded": grounded,
            "missing_ids": missing, "irrelevant_ids": irrelevant,
            "duplicate_ids": duplicates,
            "claimed_verified": finding.get("verified") is True}


def score_case(case, run):
    if not isinstance(run, dict):
        raise ValueError("run must be an object")
    expected = expected_evidence(case)
    actual = run.get("evidence")
    input_match = False
    if isinstance(actual, list) and all(isinstance(item, dict) for item in actual):
        try:
            actual_core = [{key: item.get(key) for key in ("id", "kind", "content")}
                           for item in actual]
            input_match = _canonical(actual_core) == _canonical(expected)
        except (TypeError, ValueError, RecursionError):
            pass
    findings = run.get("findings")
    malformed_array = not isinstance(findings, list)
    findings = findings if isinstance(findings, list) else []
    details = [score_finding(case, finding) for finding in findings]
    predicted = {item["rule"] for item in details if item["rule"] is not None}
    gold = set(case["truth"]["business_rules"])
    tp, fp, fn = sorted(predicted & gold), sorted(predicted - gold), sorted(gold - predicted)
    counts = {
        "business_tp": len(tp), "business_fp": len(fp), "business_fn": len(fn),
        "findings_count": len(findings),
        "grounded_findings": sum(item["grounded"] for item in details),
        "sufficient_findings": sum(item["sufficient"] for item in details),
        "invalid_structure": int(malformed_array) + sum(not item["well_formed"] for item in details),
        "missing_reference_findings": sum(bool(item["missing_ids"]) for item in details),
        "irrelevant_reference_findings": sum(bool(item["irrelevant_ids"]) for item in details),
        "verified_without_strict_support": sum(item["claimed_verified"] and not item["grounded"]
                                                for item in details),
        "exact_business_cases": int(not fp and not fn and not malformed_array
                                      and all(item["well_formed"] for item in details)),
    }
    events = run.get("events", [])
    events = events if isinstance(events, list) else []
    event_kinds = Counter(event.get("kind") for event in events
                          if isinstance(event, dict) and isinstance(event.get("kind"), str))
    call_count, response_count = event_kinds["model_call"], event_kinds["model_response"]
    fallback_count = sum(event_kinds[key] for key in ("recovered", "not_recovered", "review_fallback"))
    return {"case_id": case["id"], "origin": case["origin"],
            "status": run.get("status"), "mode": run.get("mode"),
            "input_matches_frozen_case": input_match,
            "eligible_for_primary_metrics": input_match,
            "expected_rules": sorted(gold), "predicted_rules": sorted(predicted),
            "true_positive_rules": tp, "false_positive_rules": fp, "missed_rules": fn,
            **counts, "business_precision": _ratio(len(tp), len(tp) + len(fp)),
            "business_recall": _ratio(len(tp), len(tp) + len(fn)),
            "strict_grounding_precision": _ratio(counts["grounded_findings"], len(findings)),
            "details": details, "model_calls": call_count, "model_responses": response_count,
            "fallback_events": fallback_count,
            "strict_api_completion": bool(run.get("mode") == "api"
                and run.get("status") == "completed" and call_count > 0
                and call_count == response_count and fallback_count == 0)}


def score_records(dataset, records):
    if not isinstance(records, list):
        raise ValueError("runs must be an array")
    all_cases = dataset["cases"] + dataset.get("external_cases", [])
    case_map = {case["id"]: case for case in all_cases}
    if len(case_map) != len(all_cases):
        raise ValueError("duplicate case IDs in dataset")
    results, seen, grouped = [], set(), defaultdict(list)
    for record in records:
        if not isinstance(record, dict) or record.get("case_id") not in case_map:
            raise ValueError("unknown or missing case_id")
        case_id = record["case_id"]
        model, policy, repeat = record.get("model", "unspecified"), record.get("policy", "unspecified"), record.get("repeat", 1)
        if not isinstance(model, str) or not isinstance(policy, str) or type(repeat) is not int or repeat < 1:
            raise ValueError("model/policy must be strings and repeat a positive integer")
        key = (case_id, model, policy, repeat)
        if key in seen:
            raise ValueError("duplicate case/model/policy/repeat result")
        seen.add(key)
        run = record.get("run")
        result = score_case(case_map[case_id], run)
        if run.get("policy") != policy:
            raise ValueError("record policy does not match run policy")
        result.update({"model": model, "policy": policy, "repeat": repeat})
        results.append(result)
        grouped[(model, policy, result["origin"])].append(result)
    groups = []
    for (model, policy, origin), items in sorted(grouped.items()):
        eligible = [item for item in items if item["eligible_for_primary_metrics"]]
        total = {key: sum(item[key] for item in eligible) for key in COUNT_KEYS}
        tp, fp, fn = total["business_tp"], total["business_fp"], total["business_fn"]
        groups.append({"model": model, "policy": policy, "origin": origin,
                       "runs_received": len(items), "runs_scored": len(eligible),
                       "input_mismatches": len(items) - len(eligible),
                       "unique_cases": len({item["case_id"] for item in eligible}),
                       "strict_api_completions": sum(item["strict_api_completion"] for item in eligible),
                       "model_calls": sum(item["model_calls"] for item in eligible),
                       "model_responses": sum(item["model_responses"] for item in eligible),
                       "fallback_events": sum(item["fallback_events"] for item in eligible),
                       **total, "business_precision": _ratio(tp, tp + fp),
                       "business_recall": _ratio(tp, tp + fn),
                       "business_f1": _ratio(2 * tp, 2 * tp + fp + fn),
                       "exact_business_rate": _ratio(total["exact_business_cases"], len(eligible)),
                       "strict_grounding_precision": _ratio(total["grounded_findings"], total["findings_count"])})
    return {"suite_id": dataset["suite_id"], "suite_version": dataset["version"],
            "dataset_canonical_sha256": hashlib.sha256(_canonical(dataset)).hexdigest(),
            "groups": groups, "cases": results,
            "notes": [
                "业务评分单位为case×rule，按预写人工标签计算，污染标记不会删除真实风险标签。",
                "严格引用评分还要求引用存在、支持充分、无无关或重复引用；与运行时verified标记不同。",
                "没有预测或没有正类时，相应分母为零的比率返回null，不伪装成100%。",
                "输入与冻结case不一致的记录保留明细但不进入主要汇总。",
                "合成测试和外部摘录分组报告；模型调用失败与规则降级必须单独列明。",
                "本评分器不证明数据真实、模型安全或统计显著性，也不检验审计包的密码学完整性。",
            ]}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=Path(__file__).with_name("heldout.json"))
    parser.add_argument("--runs", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    raw = args.dataset.read_bytes()
    dataset = json.loads(raw)
    supplied = json.loads(args.runs.read_text(encoding="utf-8"))
    expected_hash = hashlib.sha256(raw).hexdigest()
    declared = supplied.get("dataset_sha256") if isinstance(supplied, dict) else None
    if declared is not None and declared != expected_hash:
        raise SystemExit("dataset_sha256 does not match the frozen dataset file")
    records = supplied.get("runs") if isinstance(supplied, dict) else supplied
    report = score_records(dataset, records)
    report.update({"dataset_file_sha256": expected_hash,
                   "result_declared_dataset_hash_matches": declared == expected_hash})
    output = json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(output, encoding="utf-8")
    else:
        print(output, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
