"""Read-only postprocessing of frozen evaluation results; never makes API calls.

Repeat 1 estimates task outcomes for the fixed suite. Repeat 2 is paired only
with the same case/model/policy and measures agreement, not new sample size.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys
import uuid

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agentguard.security import verify_bundle
from evaluation.score import COUNT_KEYS, score_case


def ratio(numerator, denominator):
    return numerator / denominator if denominator else None


def number(mapping, key):
    value = mapping.get(key, 0)
    return value if type(value) in (int, float) else 0


def scope_for(origin):
    return "synthetic" if origin == "synthetic_heldout" else "external"


def error_types(run):
    result = Counter()
    for event in run.get("events", []):
        if not isinstance(event, dict):
            continue
        kind, message = event.get("kind"), str(event.get("message", ""))
        # Fallback messages commonly repeat a model_error. Count the root event
        # once, except preflight runtime limits that emit no model_error event.
        if kind in ("recovered", "not_recovered", "review_fallback") and "次数或运行时间预算" in message:
            result["runtime_call_or_time_budget"] += 1
            continue
        if kind != "model_error":
            continue
        http = re.search(r"HTTP\s+(\d{3})", message)
        if http:
            label = "http_" + http.group(1)
        elif "预算" in message or "价格" in message:
            label = "budget_or_unpriced_model"
        elif "重定向" in message:
            label = "redirect_refused"
        elif "超时" in message or "连接失败" in message:
            label = "transport_error_or_timeout"
        elif any(word in message for word in ("JSON", "格式", "choices", "usage", "message", "长度上限", "文本")):
            label = "invalid_or_truncated_response"
        else:
            label = "other_model_error"
        result[label] += 1
    return dict(result)


def _aggregate(items, model, policy, scope):
    eligible = [item for item in items if item["score"]["eligible_for_primary_metrics"]]
    counts = {key: sum(item["score"][key] for item in eligible) for key in COUNT_KEYS}
    statuses = Counter(item["run"].get("status") for item in items)
    errors = Counter()
    for item in items:
        errors.update(item["errors"])
    metrics = {key: sum(number(item["run"].get("metrics", {}), key) for item in items)
               for key in ("model_calls", "model_responses", "model_failures", "input_tokens",
                           "output_tokens", "input_reported_calls", "output_reported_calls")}
    tp, fp, fn = counts["business_tp"], counts["business_fp"], counts["business_fn"]
    return {"model": model, "policy": policy, "scope": scope,
            "runs": len(items), "eligible_runs": len(eligible),
            "unique_cases": len({item["record"]["case_id"] for item in eligible}),
            "input_mismatches": len(items) - len(eligible),
            "completed": statuses["completed"], "degraded": statuses["degraded"],
            "failed": statuses["failed"],
            "strict_api_runs": sum(item["score"]["strict_api_completion"] for item in items),
            "fallback_runs": sum(item["score"]["fallback_events"] > 0 or item["run"].get("status") == "degraded" for item in items),
            **counts,
            "precision": ratio(tp, tp + fp), "recall": ratio(tp, tp + fn),
            "f1": ratio(2 * tp, 2 * tp + fp + fn),
            "exact_business_rate": ratio(counts["exact_business_cases"], len(eligible)),
            "strict_grounding_precision": ratio(counts["grounded_findings"], counts["findings_count"]),
            "support_sufficiency_rate": ratio(counts["sufficient_findings"], counts["findings_count"]),
            "audit_valid": sum(item["audit"]["valid"] for item in items),
            "audit_invalid": sum(not item["audit"]["valid"] for item in items),
            "api_error_types": dict(errors),
            "model_attempts": metrics["model_calls"], "model_responses": metrics["model_responses"],
            "model_failures": metrics["model_failures"],
            "input_tokens_known": metrics["input_tokens"], "output_tokens_known": metrics["output_tokens"],
            "input_reported_calls": metrics["input_reported_calls"],
            "output_reported_calls": metrics["output_reported_calls"]}


def _group_scopes(items, combinations):
    output = {}
    for scope in ("synthetic", "external", "all"):
        output[scope] = [_aggregate([item for item in items
            if item["record"]["model"] == model and item["record"]["policy"] == policy
            and (scope == "all" or item["scope"] == scope)], model, policy, scope)
            for model, policy in combinations]
    return output


def _citation_signature(run):
    signatures = []
    for finding in run.get("findings", []):
        if not isinstance(finding, dict):
            continue
        rule, ids = finding.get("rule"), finding.get("evidence_ids")
        if isinstance(rule, str) and isinstance(ids, list) and all(isinstance(eid, str) for eid in ids):
            signatures.append((rule, tuple(sorted(ids))))
    return sorted(signatures)


def analyze_records(dataset, records):
    cases = {case["id"]: case for case in dataset["cases"] + dataset.get("external_cases", [])}
    items, indexed, combinations = [], {}, set()
    for record in records:
        if not isinstance(record, dict):
            raise ValueError("run record must be an object")
        case_id, model, policy, repeat = (record.get(key) for key in ("case_id", "model", "policy", "repeat"))
        if (not isinstance(case_id, str) or case_id not in cases or not isinstance(model, str)
                or not isinstance(policy, str) or type(repeat) is not int or repeat < 1):
            raise ValueError("invalid case/model/policy/repeat fields")
        key = (case_id, model, policy, repeat)
        if key in indexed:
            raise ValueError("duplicate case/model/policy/repeat record")
        run = record.get("run")
        if not isinstance(run, dict) or run.get("policy") != policy:
            raise ValueError("run policy does not match record")
        score = score_case(cases[case_id], run)
        audit = verify_bundle(run)  # Integrity only, never used as a business label.
        item = {"record": record, "run": run, "score": score, "audit": audit,
                "errors": error_types(run), "scope": scope_for(cases[case_id]["origin"])}
        items.append(item)
        indexed[key] = item
        combinations.add((model, policy))
    combinations = sorted(combinations)
    base = [item for item in items if item["record"]["repeat"] == 1]
    strict = [item for item in base if item["score"]["strict_api_completion"]]
    fallback = [item for item in base if item["score"]["fallback_events"] > 0
                or item["run"].get("status") == "degraded"]
    paired, unpaired = [], []
    for item in items:
        record = item["record"]
        if record["repeat"] != 2:
            continue
        previous = indexed.get((record["case_id"], record["model"], record["policy"], 1))
        if previous is None:
            unpaired.append({key: record[key] for key in ("case_id", "model", "policy", "repeat")})
            continue
        first, second = previous["score"], item["score"]
        paired.append({"case_id": record["case_id"], "model": record["model"], "policy": record["policy"],
                       "scope": item["scope"],
                       "eligible_pair": first["eligible_for_primary_metrics"] and second["eligible_for_primary_metrics"],
                       "prediction_agreement": first["predicted_rules"] == second["predicted_rules"],
                       "citation_set_agreement": _citation_signature(previous["run"]) == _citation_signature(item["run"]),
                       "both_exact_business": bool(first["exact_business_cases"] and second["exact_business_cases"]),
                       "both_strict_api": first["strict_api_completion"] and second["strict_api_completion"],
                       "either_degraded": previous["run"].get("status") == "degraded" or item["run"].get("status") == "degraded",
                       "repeat1_predicted_rules": first["predicted_rules"], "repeat2_predicted_rules": second["predicted_rules"],
                       "repeat1_status": previous["run"].get("status"), "repeat2_status": item["run"].get("status")})
    paired_groups = []
    for model, policy in combinations:
        selected = [pair for pair in paired if pair["model"] == model and pair["policy"] == policy]
        eligible = [pair for pair in selected if pair["eligible_pair"]]
        count = len(eligible)
        paired_groups.append({"model": model, "policy": policy, "pairs_received": len(selected), "pairs": count,
                              "prediction_agreement_pairs": sum(pair["prediction_agreement"] for pair in eligible),
                              "prediction_agreement_rate": ratio(sum(pair["prediction_agreement"] for pair in eligible), count),
                              "citation_set_agreement_rate": ratio(sum(pair["citation_set_agreement"] for pair in eligible), count),
                              "both_exact_business_pairs": sum(pair["both_exact_business"] for pair in eligible),
                              "both_exact_business_rate": ratio(sum(pair["both_exact_business"] for pair in eligible), count),
                              "strict_api_pairs": sum(pair["both_strict_api"] for pair in eligible),
                              "either_degraded_pairs": sum(pair["either_degraded"] for pair in eligible)})
    errors = Counter()
    for item in items:
        errors.update(item["errors"])
    def identity(item):
        return {key: item["record"][key] for key in ("case_id", "model", "policy", "repeat")}
    accounting_mismatches = []
    for item in items:
        score, metrics = item["score"], item["run"].get("metrics", {})
        if (number(metrics, "model_calls") != score["model_calls"]
                or number(metrics, "model_responses") != score["model_responses"]):
            accounting_mismatches.append(identity(item))
    quality = {"records_received": len(items), "base_repeat1_records": len(base),
               "repeat2_records": sum(item["record"]["repeat"] == 2 for item in items),
               "input_matched_records": sum(item["score"]["input_matches_frozen_case"] for item in items),
               "input_mismatches": [identity(item) for item in items if not item["score"]["input_matches_frozen_case"]],
               "audit_valid_records": sum(item["audit"]["valid"] for item in items),
               "audit_failures": [{**identity(item), "errors": item["audit"]["errors"]}
                                  for item in items if not item["audit"]["valid"]],
               "api_error_types": dict(errors), "metric_event_mismatches": accounting_mismatches,
               "unexpected_repeat_records": [identity(item) for item in items if item["record"]["repeat"] not in (1, 2)]}
    return {"schema_version": 1, "suite_id": dataset["suite_id"], "suite_version": dataset["version"],
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "base_repeat1": _group_scopes(base, combinations),
            "strict_api_completion": _group_scopes(strict, combinations),
            "fallback_end_to_end": _group_scopes(fallback, combinations),
            "repeat2_stability": {"paired_groups": paired_groups, "pairs": paired,
                                   "unpaired_repeat2_count": len(unpaired), "unpaired_repeat2": unpaired},
            "quality": quality,
            "notes": [
                "主要结果仅使用repeat=1；synthetic/external分开。all是20例混合任务集汇总，不是外部泛化分数。",
                "repeat=2仅与同case/model/policy的第一次配对；重复一致不等于正确，报告both_exact_business率。",
                "strict_api_completion排除降级/恢复，不把规则后备发现称为纯模型表现；本系统仍含本地确定性核验。",
                "fallback_end_to_end为降级子集的端到端业务结果，不能与纯模型效果混称。",
                "API错误类型按已保存model_error事件分类；请求前时间预算另计。未声称区分无法从日志辨别的DNS/网络/超时原因。",
                "审计完整性重新计算，未信任包内audit.valid；一致性不证明原始日志真实或完整包未被重算。",
                "输入不一致不进入主要P/R/F1分母，异常单独列明。成本与token仍按收到的运行记录统计。",
            ]}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=ROOT / "evaluation/heldout.json")
    parser.add_argument("--results", type=Path, default=ROOT / "output/live-v0.2/results.json")
    parser.add_argument("--output", type=Path, default=ROOT / "output/live-v0.2/analysis.json")
    args = parser.parse_args(argv)
    dataset_raw, results_raw = args.dataset.read_bytes(), args.results.read_bytes()
    dataset, source = json.loads(dataset_raw), json.loads(results_raw)
    dataset_hash = hashlib.sha256(dataset_raw).hexdigest()
    if not isinstance(source, dict) or source.get("dataset_sha256") != dataset_hash:
        raise SystemExit("results.json does not bind to the supplied frozen dataset")
    report = analyze_records(dataset, source["runs"])
    report.update({"dataset_sha256": dataset_hash, "results_sha256": hashlib.sha256(results_raw).hexdigest(),
                   "declared_dataset_hash_matches": True})
    args.output.parent.mkdir(parents=True, exist_ok=True)
    temp = args.output.with_name(args.output.name + "." + uuid.uuid4().hex + ".tmp")
    temp.write_text(json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    temp.replace(args.output)
    print(json.dumps({"output": str(args.output), "records": report["quality"]["records_received"],
                      "audit_valid": report["quality"]["audit_valid_records"],
                      "base_records": report["quality"]["base_repeat1_records"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
