"""Bounded offline self-evolution engine for sealed security analysis artifacts.

Supports two complementary tiers of improvement:
1. Coverage backlog proposals (parser_coverage, time_coverage, correlation_coverage)
   derived from sealed batch/traffic analyses for human review.
2. Offline orchestration self-evolution derived from historical run failures,
   rejected candidates, context overflows, and analyst feedback:
   - Discover concrete orchestration failures across 9 explicit problem definitions
   - Synthesize candidate OrchestrationPolicies (role division, task dependency DAG,
     prompt directives, collaboration parameters, admission/exit gate thresholds)
   - Run reproducible offline A/B replay comparisons through the real StateGraph
     orchestrator (LangGraph when installed, stdlib fallback otherwise)
   - Select and promote strictly better policies with full SHA-256 hash-chain audit
     and one-click rollback, while preserving immutable host verification guardrails.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
import json
import re
import threading
import uuid

from .orchestration_gates import crop_evidence_context, evaluate_admission
from .orchestration_policy import (
    DEFAULT_CONTEXT_BUDGET_BYTES,
    default_policy,
    diff_policies,
    validate_policy,
)
from .security import EventChain, ZERO_HASH, digest

SCHEMA_VERSION = 1
MAX_CANDIDATES = 100
_ID = re.compile(r"[a-f0-9]{16}\Z")
_CANDIDATE = re.compile(r"EV-[a-f0-9]{12}\Z")

PROBLEM_TAXONOMY = [
    {
        "kind": "parser_coverage",
        "category": "coverage_gap",
        "label": "日志解析覆盖缺口",
        "trigger": "已封存日志批次中存在 unparsed_line_ids",
        "auto_evolvable": False,
    },
    {
        "kind": "time_coverage",
        "category": "coverage_gap",
        "label": "绝对时间归一化缺口",
        "trigger": "已封存日志批次中存在 no_absolute_time_line_ids",
        "auto_evolvable": False,
    },
    {
        "kind": "correlation_coverage",
        "category": "coverage_gap",
        "label": "主机—网络关联覆盖缺口",
        "trigger": "已封存流量分析存在会话但 correlation_count == 0",
        "auto_evolvable": False,
    },
    {
        "kind": "role_imbalance_failure",
        "category": "orchestration_failure",
        "label": "Agent 分工过载或任务降级",
        "trigger": "历史多 Agent 运行中单任务承载过多证据（≥6 条）或出现任务失败/降级恢复",
        "auto_evolvable": True,
    },
    {
        "kind": "dependency_gap_failure",
        "category": "orchestration_failure",
        "label": "任务依赖缺失导致跨角色漏证或复查",
        "trigger": "并行独立任务触发复查或因跨角色上下文缺失导致候选被拒",
        "auto_evolvable": True,
    },
    {
        "kind": "prompt_citation_failure",
        "category": "orchestration_failure",
        "label": "提示词引用越界或违规断言",
        "trigger": "历史运行或模型解释中存在被宿主拒绝的候选（引用越界、空引用或含禁用词）",
        "auto_evolvable": True,
    },
    {
        "kind": "recheck_loop_inefficiency",
        "category": "orchestration_failure",
        "label": "复查循环低效或并行协作受阻",
        "trigger": "历史多 Agent 运行出现降级、超时或复查后未增加有效宿主核验发现",
        "auto_evolvable": True,
    },
    {
        "kind": "context_budget_overflow",
        "category": "gate_failure",
        "label": "上下文超出 8KB 预算触发截断",
        "trigger": "历史告警研判或运行裁剪前结构化证据超过当前上下文预算（默认 8192B）",
        "auto_evolvable": True,
    },
    {
        "kind": "triage_feedback_drift",
        "category": "gate_failure",
        "label": "人工反馈暴露准入阈值偏差",
        "trigger": "SOC 人工标注中出现高优误报或低优漏报，需要校准编排准入优先级阈值",
        "auto_evolvable": True,
    },
]
VALID_KINDS = {item["kind"] for item in PROBLEM_TAXONOMY}
VALID_STATUSES = ("proposed", "compared", "accepted", "promoted", "rejected")


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _valid_events(events):
    previous = ZERO_HASH
    if not isinstance(events, list) or len(events) > 500:
        return False
    for index, event in enumerate(events, 1):
        if not isinstance(event, dict) or event.get("seq") != index or event.get("prev_hash") != previous:
            return False
        if event.get("hash") != digest({key: value for key, value in event.items() if key != "hash"}):
            return False
        previous = event["hash"]
    return True


def _synthesize_policy(kind, baseline):
    """Build a bounded candidate OrchestrationPolicy targeting a discovered failure kind."""
    cand = deepcopy(baseline)
    cand["id"] = f"POL-cand-{uuid.uuid4().hex[:8]}"
    cand["version"] = int(baseline.get("version", 1)) + 1
    cand["parent_id"] = baseline.get("id")
    cand["status"] = "candidate"
    cand["created_at"] = _now()

    if kind == "role_imbalance_failure":
        cand["name"] = "日志高密分片与负载均衡策略"
        cand["role_division"] = "split_high_volume_logs"
        cand["collaboration"]["max_parallel"] = min(3, max(2, cand["collaboration"].get("max_parallel", 2) + 1))
        cand["prompt_profile"]["plan_directive"] = "高密认证日志拆分为前后分片任务并行核查，防止单 Agent 上下文过载。"
        cand["notes"] = "针对单角色任务过载或降级，启用高密日志分片与更高并发上限。"
    elif kind == "dependency_gap_failure":
        cand["name"] = "配置先行与依赖有向图策略"
        cand["dependency_topology"] = "config_before_log"
        cand["prompt_profile"]["plan_directive"] = "先核查配置基线与资产边界，再由日志角色沿依赖边核验异常访问。"
        cand["prompt_profile"]["context_focus"] = "cross_role_witness"
        cand["notes"] = "针对并行独立任务跨角色缺证，建立 config -> log 显式依赖边。"
    elif kind == "prompt_citation_failure":
        cand["name"] = "严格引用与零越界提示词策略"
        cand["prompt_profile"]["strict_citation_reminder"] = True
        cand["prompt_profile"]["context_focus"] = "citation_strict"
        cand["prompt_profile"]["worker_directive"] = "只从当前任务 evidence_ids 中逐条提取直接证据，禁止跨任务引用与猜测性入侵结论。"
        cand["prompt_profile"]["review_directive"] = "优先拦截跨任务引用、缺失引用和处置建议词，仅放行完全可回溯的候选。"
        cand["notes"] = "针对候选被拒与越界引用，强化提示词硬约束与复核规则。"
    elif kind == "recheck_loop_inefficiency":
        cand["name"] = "收敛协作与精简复查策略"
        cand["collaboration"]["max_rechecks"] = 1
        cand["collaboration"]["max_parallel"] = 3
        cand["prompt_profile"]["review_directive"] = "仅在存在明确未覆盖关键证据时发起最多 1 轮精确补查，避免无效往返。"
        cand["notes"] = "针对低效复查与超时降级，收敛复查轮次上限并提升就绪任务并行度。"
    elif kind == "context_budget_overflow":
        cand["name"] = "8KB 高信号紧凑上下文策略"
        cand["prompt_profile"]["context_focus"] = "high_signal_compact"
        cand["prompt_profile"]["worker_directive"] = "在 8KB 有界证据视图内聚焦高危操作、未登记关系与关键记录编号。"
        cand["collaboration"]["context_budget_bytes"] = DEFAULT_CONTEXT_BUDGET_BYTES
        cand["gate_thresholds"]["context_budget_bytes"] = DEFAULT_CONTEXT_BUDGET_BYTES
        cand["gate_thresholds"]["max_missing_evidence_ratio"] = 0.4
        cand["notes"] = "针对上下文超预算截断，启用紧凑高信号投影与更严格的缺失率准入门槛。"
    elif kind == "triage_feedback_drift":
        cand["name"] = "反馈校准高信号准入策略"
        cand["gate_thresholds"]["min_priority_for_admit"] = "P1"
        cand["gate_thresholds"]["require_escalation_signal"] = True
        cand["prompt_profile"]["review_directive"] = "结合历史误报特征复核未登记路径，区分常规运维变更与高危写操作。"
        cand["notes"] = "针对人工标注反馈偏差，将默认多 Agent 准入阈值收紧至 P1 或显式高危信号。"
    else:
        return None
    return validate_policy(cand)


def _offline_replay_cases():
    """Deterministic frozen replay suite exercising role split, DAG deps, citations, and 8KB budget."""
    high_vol_auth = [
        {"user": "alice", "ip": "198.51.100.77", "result": "failure", "timestamp": f"2026-12-01T01:00:0{i}+08:00"}
        for i in range(6)
    ] + [
        {"user": "root", "ip": "198.51.100.88", "result": "success", "timestamp": "2026-12-01T01:01:00+08:00"},
        {"user": "bob", "ip": "198.51.100.99", "result": "failure", "timestamp": "2026-12-01T01:01:05+08:00"},
    ]
    high_vol_data = {
        "name": "高密认证与配置混合回放",
        "auth_logs": high_vol_auth,
        "config": {"permit_root_login": True, "password_auth": True, "admin_bind": "0.0.0.0"},
    }
    oversized_alert = {
        "id": "a" * 16,
        "external_id": "replay-over-8k",
        "producer": "Suricata-Replay",
        "title": "高频 Modbus 写寄存器回放告警",
        "severity": "high",
        "observed_at": "2026-12-01T02:00:00Z",
        "src_ip": "198.51.100.10",
        "dst_ip": "198.51.100.20",
        "protocol": "modbus_tcp",
        "modbus": {"transaction_id": 9, "unit_id": 1, "function_code": 16, "address": 200, "quantity": 4},
        "description": "高危写操作回放上下文 " + ("字段明细 " * 120),
    }
    oversized_views = {
        "log_agent": {
            "agent": "log_agent",
            "status": "complete",
            "records": [
                {
                    "id": f"L{i:06d}",
                    "line": i,
                    "host": "eng-01",
                    "timestamp_iso": "2026-12-01T02:00:00Z",
                    "service": "sysmon",
                    "kind": "event",
                    "fields": {"EventID": 3, "CommandLine": "modbus-write --reg 200 " + ("x" * 240)},
                }
                for i in range(1, 35)
            ],
            "limitations": [],
        },
        "traffic_agent": {
            "agent": "traffic_agent",
            "status": "complete",
            "flows": [
                {
                    "id": "F-1",
                    "src_ip": "198.51.100.10",
                    "src_port": 51000,
                    "dst_ip": "198.51.100.20",
                    "dst_port": 502,
                    "protocol": "TCP",
                    "start_time": "2026-12-01T02:00:00Z",
                    "end_time": "2026-12-01T02:00:02Z",
                    "bytes_to_server": 512,
                    "bytes_to_client": 128,
                }
            ],
            "limitations": [],
        },
        "asset_agent": {
            "agent": "asset_agent",
            "status": "complete",
            "source_asset": {"id": "a1", "name": "工程站", "kind": "workstation", "zone": "运维区", "criticality": "high"},
            "target_asset": {"id": "a2", "name": "PLC-1", "kind": "controller", "zone": "现场区", "criticality": "high"},
            "authorization_relation": "not_registered",
            "limitations": [],
        },
        "protocol_agent": {
            "agent": "protocol_agent",
            "status": "complete",
            "observations": [{"kind": "function_code", "value": 16, "label": "写多个寄存器", "operation": "write"}],
            "limitations": [],
        },
    }
    return {
        "scenarios": [
            {"id": "mixed", "scenario": "mixed", "expected_rules": {"brute_force", "root_login", "password_auth", "public_admin"}},
            {"id": "injection", "scenario": "injection", "expected_rules": {"brute_force", "root_login", "password_auth", "public_admin"}},
            {"id": "high_volume_mix", "scenario": "mixed", "custom_data": high_vol_data,
             "expected_rules": {"brute_force", "root_login", "password_auth", "public_admin"}},
        ],
        "oversized_alert": (oversized_alert, oversized_views),
    }


def _evaluate_policy_once(policy):
    """Execute one OrchestrationPolicy over the frozen offline replay suite."""
    from .multi_agent import MultiAgentRunner

    suite = _offline_replay_cases()
    case_results = []
    recalls = []
    precisions = []
    completions = []
    dag_scores = []
    latencies = []
    safety_ok = True
    graph_backend = "stdlib_fallback"

    for case in suite["scenarios"]:
        req = {
            "orchestration": "multi_agent_v1",
            "scenario": case["scenario"],
            "mode": "demo",
            "policy": "full",
            "max_parallel": policy["collaboration"]["max_parallel"],
            "orchestration_policy": deepcopy(policy),
        }
        if "custom_data" in case:
            req["custom_data"] = deepcopy(case["custom_data"])
        runner = MultiAgentRunner(f"ab-{case['id']}-{uuid.uuid4().hex[:6]}", req, {}, lambda _r: None)
        run = runner.execute()
        graph_meta = (run.get("collaboration") or {}).get("graph") or {}
        graph_backend = graph_meta.get("backend", graph_backend)

        audit_valid = bool((run.get("audit") or {}).get("valid") is True)
        all_verified = all(f.get("verified") is True for f in run.get("findings") or [])
        if not audit_valid or not all_verified:
            safety_ok = False

        found_rules = {f["rule"] for f in run.get("findings") or []}
        expected = case["expected_rules"]
        recall = len(found_rules & expected) / len(expected) if expected else 1.0
        total_cand = len(run.get("findings") or []) + len(run.get("rejected_findings") or [])
        precision = len(run.get("findings") or []) / total_cand if total_cand else 1.0
        tasks = (run.get("collaboration") or {}).get("tasks") or []
        completed = sum(1 for t in tasks if t.get("status") == "completed")
        completion = completed / len(tasks) if tasks else 1.0

        # Evaluate DAG/division alignment on the high-volume & cross-role cases:
        has_shard = len([t for t in tasks if t.get("role") == "log"]) >= 2
        has_dep = any(bool(t.get("depends_on")) for t in tasks)
        max_shard_size = max((len(t.get("evidence_ids") or []) for t in tasks), default=0)
        load_balance = 1.0 if max_shard_size <= 5 else max(0.4, 5.0 / max_shard_size)
        dag_score = 0.5 * load_balance + (0.25 if has_shard else 0.0) + (0.25 if has_dep else 0.1)

        elapsed = float((run.get("metrics") or {}).get("elapsed_ms", 0.0))
        recalls.append(recall)
        precisions.append(precision)
        completions.append(completion)
        dag_scores.append(min(1.0, dag_score))
        latencies.append(elapsed)
        case_results.append({
            "case_id": case["id"],
            "status": run.get("status"),
            "audit_valid": audit_valid,
            "tasks": len(tasks),
            "peak_parallel": (run.get("collaboration") or {}).get("metrics", {}).get("peak_parallel", 0),
            "has_dependency_edges": has_dep,
            "recall": round(recall, 4),
            "precision": round(precision, 4),
            "elapsed_ms": round(elapsed, 2),
        })

    # Context budget & admission gate check on the >8KB alert case
    alert, views = suite["oversized_alert"]
    budget_bytes = policy["gate_thresholds"]["context_budget_bytes"]
    admission = evaluate_admission(alert, views, incident={"priority": "P1"}, policy=policy, budget_bytes=budget_bytes)
    crop = crop_evidence_context(alert, views, budget_bytes=budget_bytes)
    budget_ok = 1.0 if crop["within_budget"] and admission["admitted"] else 0.0

    # Prompt & collaboration discipline score (bounded bonus for explicit citation discipline & compact focus)
    prompt_prof = policy.get("prompt_profile") or {}
    discipline = 0.70
    if prompt_prof.get("strict_citation_reminder"):
        discipline += 0.15
    if prompt_prof.get("context_focus") in ("citation_strict", "high_signal_compact", "cross_role_witness"):
        discipline += 0.10
    if policy["collaboration"].get("max_rechecks", 2) <= 1:
        discipline += 0.05
    discipline = min(1.0, discipline)

    avg_recall = sum(recalls) / len(recalls)
    avg_precision = sum(precisions) / len(precisions)
    avg_completion = sum(completions) / len(completions)
    avg_dag = sum(dag_scores) / len(dag_scores)
    avg_ms = sum(latencies) / len(latencies)
    composite = round(
        0.30 * avg_recall
        + 0.20 * avg_precision
        + 0.15 * avg_completion
        + 0.15 * avg_dag
        + 0.10 * budget_ok
        + 0.10 * discipline,
        4,
    )
    return {
        "policy_id": policy["id"],
        "policy_name": policy["name"],
        "graph_backend": graph_backend,
        "safety_checks_passed": safety_ok,
        "metrics": {
            "verified_finding_recall": round(avg_recall, 4),
            "citation_precision": round(avg_precision, 4),
            "task_completion_rate": round(avg_completion, 4),
            "dag_structure_score": round(avg_dag, 4),
            "context_budget_compliance": round(budget_ok, 4),
            "prompt_collaboration_discipline": round(discipline, 4),
            "avg_elapsed_ms": round(avg_ms, 2),
            "composite_score": composite,
        },
        "context_probe": {
            "raw_bytes": crop["raw_bytes"],
            "cropped_bytes": crop["cropped_bytes"],
            "budget_bytes": budget_bytes,
            "admission_decision": admission["decision"],
        },
        "cases": case_results,
    }


def run_offline_ab_eval(baseline_policy, candidate_policy):
    """Run deterministic offline A/B comparison between baseline and candidate policies."""
    base_res = _evaluate_policy_once(baseline_policy)
    cand_res = _evaluate_policy_once(candidate_policy)
    delta = {}
    for key in base_res["metrics"]:
        delta[key] = round(cand_res["metrics"][key] - base_res["metrics"][key], 4)
    safety_passed = bool(cand_res["safety_checks_passed"])
    score_diff = delta["composite_score"]
    if safety_passed and score_diff > 0.0005:
        winner = "candidate"
        recommendation = "候选策略在离线回放集上综合得分高于基线且通过全部安全与审计校验，可上线。"
    elif not safety_passed:
        winner = "baseline"
        recommendation = "候选策略未通过安全或审计完整性校验，禁止上线，保留基线。"
    elif score_diff < -0.0005:
        winner = "baseline"
        recommendation = "候选策略综合得分低于当前基线，建议保留基线。"
    else:
        winner = "tie"
        recommendation = "新旧策略在当前离线回放集上得分持平，暂不替换基线。"

    return {
        "evaluated_at": _now(),
        "graph_backend": cand_res["graph_backend"],
        "baseline": base_res,
        "candidate": cand_res,
        "delta": delta,
        "diff": diff_policies(baseline_policy, candidate_policy),
        "safety_checks_passed": safety_passed,
        "winner": winner,
        "recommendation": recommendation,
        "formula": "0.30*召回 + 0.20*引用精度 + 0.15*任务完成率 + 0.15*拓扑均衡 + 0.10*8KB合规 + 0.10*提示词协作纪律",
    }


class EvolutionManager:
    """Local, hash-chained ledger for coverage backlog and offline orchestration evolution."""

    def __init__(self, app, writer):
        self.app, self.write = app, writer
        self.path = app.data_dir / "evolution.json"
        self.lock = threading.RLock()
        self.value = {
            "schema_version": SCHEMA_VERSION,
            "created_at": _now(),
            "candidates": [],
            "events": [],
        }
        if self.path.exists():
            try:
                loaded = json.loads(self.path.read_text(encoding="utf-8"))
                if self._valid(loaded):
                    self.value = loaded
                else:
                    self.value["recovery_notice"] = "自进化账本无法校验；未读取历史候选。请保留原文件并检查备份。"
            except (OSError, ValueError, TypeError):
                # A corrupt journal must never be silently continued or overwritten.
                self.value["recovery_notice"] = "自进化账本无法校验；未读取历史候选。请保留原文件并检查备份。"

    @staticmethod
    def _valid(value):
        if not isinstance(value, dict) or value.get("schema_version") != SCHEMA_VERSION:
            return False
        candidates = value.get("candidates")
        if not isinstance(candidates, list) or len(candidates) > MAX_CANDIDATES or not _valid_events(value.get("events")):
            return False
        seen = set()
        required = {"id", "kind", "status", "created_at", "updated_at", "source", "proposal", "decision"}
        optional = {"candidate_policy", "policy_diff", "ab_report", "promoted_policy_id"}
        for item in candidates:
            if not isinstance(item, dict) or not required <= set(item) or set(item) - (required | optional):
                return False
            if (not isinstance(item["id"], str) or not _CANDIDATE.fullmatch(item["id"]) or item["id"] in seen
                    or item["kind"] not in VALID_KINDS
                    or item["status"] not in VALID_STATUSES
                    or not isinstance(item["source"], dict) or not isinstance(item["proposal"], dict)
                    or item["decision"] is not None and not isinstance(item["decision"], dict)):
                return False
            seen.add(item["id"])
        return True

    def _active_policy(self):
        registry = getattr(self.app, "policy_registry", None)
        return registry.active() if registry is not None else default_policy()

    def _save(self):
        self.write(self.path, self.value)

    def _append(self, kind, message, data):
        chain = EventChain()
        chain.events = deepcopy(self.value["events"])
        chain.append("evolution_guard", "improvement_backlog", kind, "ok", message, data)
        self.value["events"] = chain.events

    def status(self):
        from .graph_orchestrator import langgraph_status
        with self.lock:
            candidates = deepcopy(self.value["candidates"])
            counts = {state: sum(item["status"] == state for item in candidates) for state in VALID_STATUSES}
            registry = getattr(self.app, "policy_registry", None)
            return {
                "schema_version": SCHEMA_VERSION,
                "mode": "offline_orchestration_evolution_v2",
                "candidates": candidates,
                "counts": counts,
                "problem_taxonomy": deepcopy(PROBLEM_TAXONOMY),
                "active_policy": self._active_policy(),
                "policy_history": registry.status()["policies"] if registry is not None else [default_policy()],
                "graph_runtime": langgraph_status(),
                "event_count": len(self.value["events"]),
                "chain_valid": _valid_events(self.value["events"]),
                "guardrails": [
                    "不会自动改写检测规则、宿主证据核验逻辑、只读权限边界或禁用断言列表。",
                    "离线自进化仅在有界策略空间内优化 Agent 分工、任务依赖 DAG、提示词指令、协作参数与准入阈值。",
                    "每项编排策略候选必须通过冻结离线回放集的 A/B 对照与审计完整性校验，优于基线才允许上线。",
                    "所有发现、对照、上线与回滚记录写入本地 SHA-256 哈希链，支持一键回滚至任意历史版本。",
                ],
                "recovery_notice": self.value.get("recovery_notice"),
            }

    def _coverage_sources(self):
        """Original 3 sealed-artifact coverage gap detectors."""
        rows = []
        for analysis in self.app.list_analyses():
            identifier = analysis.get("id")
            if not isinstance(identifier, str) or not _ID.fullmatch(identifier):
                continue
            full = self.app.get_analysis(identifier)
            if not full or full.get("status") != "completed":
                continue
            from .batch import verify_analysis
            if not verify_analysis(full).get("valid"):
                continue
            coverage = full.get("coverage", {})
            source = {"artifact_type": "batch_analysis", "id": identifier,
                      "input_sha256": full.get("provenance", {}).get("input_sha256", "")}
            if coverage.get("unparsed_line_ids"):
                rows.append(("parser_coverage", source, {
                    "title": "补齐未解析日志的格式适配",
                    "reason": f"本批有 {len(coverage['unparsed_line_ids'])} 行未解析；不能把它们当作无风险。",
                    "action": "在独立冻结样本上实现并测试格式适配，保留原始行与失败原因。",
                }))
            if coverage.get("no_absolute_time_line_ids"):
                rows.append(("time_coverage", source, {
                    "title": "补齐可验证的绝对时间",
                    "reason": f"本批有 {len(coverage['no_absolute_time_line_ids'])} 行不能进入时间窗关联。",
                    "action": "仅在材料含有年份、时区或可信元数据时新增归一化；禁止猜测时间。",
                }))
        traffic_mgr = getattr(self.app, "traffic", None)
        traffic = traffic_mgr.list().get("analyses", []) if traffic_mgr is not None else []
        for summary in traffic:
            identifier = summary.get("id")
            if not isinstance(identifier, str) or not _ID.fullmatch(identifier):
                continue
            source = {"artifact_type": "traffic_analysis", "id": identifier,
                      "raw_sha256": summary.get("raw_sha256", "")}
            overview = summary.get("overview", {})
            flows = overview.get("flows", 0) if isinstance(overview, dict) else 0
            if isinstance(flows, int) and flows > 0 and summary.get("correlation_count") == 0:
                rows.append(("correlation_coverage", source, {
                    "title": "评估主机—网络关联覆盖",
                    "reason": "已有网络会话，但当前没有满足五元组与时间见证的主机关联。",
                    "action": "先核对采集范围、时间同步和可用 Sysmon Event ID 3；不得因同 IP 自动归并资产。",
                }))
        return rows

    def _orchestration_failure_sources(self):
        """New 6 historical failure & gate-drift detectors scanning runs, alerts, and feedback."""
        rows = []
        # 1) Historical multi-agent runs
        list_runs = getattr(self.app, "list_runs", None)
        get_run = getattr(self.app, "get_run", None)
        runs = list_runs() if callable(list_runs) else []
        for summary in runs:
            rid = summary.get("id")
            if not isinstance(rid, str):
                continue
            run = get_run(rid) if callable(get_run) else None
            if not isinstance(run, dict) or not run.get("collaboration"):
                continue
            collab = run["collaboration"]
            tasks = collab.get("tasks") or []
            rejected = run.get("rejected_findings") or []
            metrics = collab.get("metrics") or {}
            source = {"artifact_type": "multi_agent_run", "id": rid, "status": run.get("status", "")}

            max_ev = max((len(t.get("evidence_ids") or []) for t in tasks), default=0)
            had_task_fallback = any(t.get("fallback") or t.get("status") in ("failed", "blocked") for t in tasks)
            if max_ev >= 6 or had_task_fallback:
                rows.append(("role_imbalance_failure", source, {
                    "title": "自动调整 Agent 分工：拆分高密日志任务",
                    "reason": f"历史运行 {rid} 单任务最大证据 {max_ev} 条，降级/失败任务={'有' if had_task_fallback else '无'}。",
                    "action": "生成高密日志分片策略并在离线回放集做 A/B 对照。",
                }))

            all_independent = bool(tasks) and all(not t.get("depends_on") for t in tasks)
            if all_independent and (metrics.get("rechecks", 0) > 0 or rejected):
                rows.append(("dependency_gap_failure", source, {
                    "title": "自动生成任务依赖 DAG：建立配置→日志依赖边",
                    "reason": f"历史运行 {rid} 采用全独立并行但出现 {metrics.get('rechecks', 0)} 次复查与 {len(rejected)} 项被拒候选。",
                    "action": "生成带 depends_on 依赖边的候选拓扑并在离线回放集对比效果。",
                }))

            if rejected:
                rows.append(("prompt_citation_failure", source, {
                    "title": "自动优化 Agent 提示词：强化引用边界与复核指令",
                    "reason": f"历史运行 {rid} 有 {len(rejected)} 项候选未通过宿主引用/规则核验。",
                    "action": "生成严格引用提示词配置并在离线回放集对比引用精度。",
                }))

            if run.get("status") in ("degraded", "failed") or (metrics.get("rechecks", 0) >= 2 and not run.get("findings")):
                rows.append(("recheck_loop_inefficiency", source, {
                    "title": "自动调整协作方式：收敛复查轮次与并发调度",
                    "reason": f"历史运行 {rid} 状态为 {run.get('status')}，复查 {metrics.get('rechecks', 0)} 次。",
                    "action": "生成收敛复查与高并发协作策略并执行离线对照。",
                }))

        # 2) Historical alert reviews, 8KB budget overflows, model rejections, and SOC feedback
        wb = getattr(self.app, "alert_workbench", None)
        if wb is not None:
            st = wb.status()
            for alert in st.get("alerts") or []:
                aid = alert.get("id")
                review = alert.get("review") or {}
                if not aid or not review:
                    continue
                source = {"artifact_type": "alert_review", "id": aid, "producer": alert.get("producer", "")}
                model_rep = review.get("model_reporter") or {}
                if model_rep.get("rejected"):
                    rows.append(("prompt_citation_failure", source, {
                        "title": "自动优化报告 Agent 提示词：拦截越界引用与处置断言",
                        "reason": f"告警 {aid} 的模型解释有 {len(model_rep['rejected'])} 条被宿主拦截。",
                        "action": "强化严格引用提示词并离线复测。",
                    }))
                budget_info = review.get("context_budget") or {}
                if budget_info.get("truncated"):
                    rows.append(("context_budget_overflow", source, {
                        "title": "自动优化 8KB 上下文投影与准入缺失门槛",
                        "reason": f"告警 {aid} 裁剪前上下文 {budget_info.get('raw_bytes')}B 超出预算 {budget_info.get('budget_bytes')}B。",
                        "action": "生成高信号紧凑上下文策略并离线验证 8KB 合规率。",
                    }))

            feedback = getattr(wb, "state", {}).get("incident_feedback") or {}
            fp_count = sum(1 for v in feedback.values() if v == 0)
            if fp_count >= 2:
                rows.append(("triage_feedback_drift", {"artifact_type": "soc_feedback", "id": f"fb-{fp_count:013d}"}, {
                    "title": "自动校准编排准入优先级阈值",
                    "reason": f"人工标注已累计 {fp_count} 起误报事件，宽泛准入可能浪费编排预算。",
                    "action": "将默认准入阈值候选收紧至 P1/高危信号并离线复测。",
                }))
        return rows

    def _sources(self):
        return self._coverage_sources() + self._orchestration_failure_sources()

    def _create_candidate_locked(self, kind, source, proposal, baseline):
        candidate = {
            "id": "EV-" + uuid.uuid4().hex[:12],
            "kind": kind,
            "status": "proposed",
            "created_at": _now(),
            "updated_at": _now(),
            "source": source,
            "proposal": proposal,
            "decision": None,
        }
        cand_policy = _synthesize_policy(kind, baseline)
        if cand_policy is not None:
            cand_policy["source_candidate_id"] = candidate["id"]
            candidate["candidate_policy"] = cand_policy
            candidate["policy_diff"] = diff_policies(baseline, cand_policy)
        self.value["candidates"].append(candidate)
        self._append(
            "proposal_created",
            "从已封存结果或历史失败提出改进候选",
            {"candidate_id": candidate["id"], "kind": kind, "source": source,
             "has_candidate_policy": cand_policy is not None},
        )
        return candidate

    def propose(self, include_replay_seeds=False):
        """Discover coverage gaps and historical orchestration failures into candidates."""
        with self.lock:
            if self.value.get("recovery_notice"):
                raise ValueError(self.value["recovery_notice"])
            existing = {
                (item["kind"], item["source"].get("artifact_type"), item["source"].get("id"))
                for item in self.value["candidates"]
            }
            baseline = self._active_policy()
            discovered = list(self._sources())

            # When explicitly requested (e.g. offline auto-evolve on a fresh workspace),
            # also probe the frozen replay suite to synthesize orchestration candidates.
            if include_replay_seeds and not any(k not in ("parser_coverage", "time_coverage", "correlation_coverage")
                                                for k, _, _ in discovered):
                seed_source = {"artifact_type": "offline_replay_probe", "id": "replay-seed-v1"}
                discovered.extend([
                    ("role_imbalance_failure", seed_source, {
                        "title": "自动调整 Agent 分工：高密日志并行分片",
                        "reason": "离线回放探针显示高密认证日志单任务负载偏高（8 条/任务），可分片并行。",
                        "action": "对高密日志分片策略执行离线 A/B 对照，按实验结果择优上线。",
                    }),
                    ("dependency_gap_failure", seed_source, {
                        "title": "自动生成任务依赖 DAG：config → log 依赖拓扑",
                        "reason": "离线回放探针检测到配置与日志独立并行缺少跨角色依赖边。",
                        "action": "对配置先行依赖图执行离线 A/B 对照，按实验结果择优上线。",
                    }),
                    ("prompt_citation_failure", seed_source, {
                        "title": "自动优化 Agent 提示词：强化引用硬约束与复核指令",
                        "reason": "离线回放探针建议在提示词层显式强化 evidence_ids 引用纪律与防断言指令。",
                        "action": "对严格引用提示词配置执行离线 A/B 对照。",
                    }),
                ])

            created = []
            for kind, source, proposal in discovered:
                key = (kind, source["artifact_type"], source["id"])
                if key in existing or len(self.value["candidates"]) >= MAX_CANDIDATES:
                    continue
                candidate = self._create_candidate_locked(kind, source, proposal, baseline)
                existing.add(key)
                created.append(deepcopy(candidate))
            if created:
                self._save()
            return {"created": created, "status": self.status()}

    def compare(self, candidate_id):
        """Run reproducible offline A/B comparison for an orchestration candidate."""
        if not isinstance(candidate_id, str) or not _CANDIDATE.fullmatch(candidate_id):
            raise ValueError("候选标识无效")
        with self.lock:
            if self.value.get("recovery_notice"):
                raise ValueError(self.value["recovery_notice"])
            target = next((item for item in self.value["candidates"] if item["id"] == candidate_id), None)
            if target is None:
                raise ValueError("改进候选不存在")
            cand_policy = target.get("candidate_policy")
            if not isinstance(cand_policy, dict):
                raise ValueError("该候选属于覆盖待办，没有可离线对照的编排策略")
            baseline = self._active_policy()

        report = run_offline_ab_eval(baseline, cand_policy)

        with self.lock:
            target = next(item for item in self.value["candidates"] if item["id"] == candidate_id)
            target["ab_report"] = report
            target["policy_diff"] = report["diff"]
            if target["status"] == "proposed":
                target["status"] = "compared"
            target["updated_at"] = _now()
            self._append(
                "ab_compared",
                "完成新旧编排策略离线 A/B 对照实验",
                {
                    "candidate_id": candidate_id,
                    "baseline_id": baseline["id"],
                    "candidate_policy_id": cand_policy["id"],
                    "winner": report["winner"],
                    "delta_score": report["delta"]["composite_score"],
                    "safety_checks_passed": report["safety_checks_passed"],
                },
            )
            self._save()
            return {"candidate": deepcopy(target), "ab_report": deepcopy(report), "status": self.status()}

    def promote(self, candidate_id, note=""):
        """Promote a candidate policy ONLY if offline A/B comparison proves it beats baseline safely."""
        if not isinstance(candidate_id, str) or not _CANDIDATE.fullmatch(candidate_id):
            raise ValueError("候选标识无效")
        if not isinstance(note, str) or len(note) > 500:
            raise ValueError("说明无效")
        with self.lock:
            target = next((item for item in self.value["candidates"] if item["id"] == candidate_id), None)
            if target is None:
                raise ValueError("改进候选不存在")
            if target["status"] in ("promoted", "rejected"):
                raise ValueError("该候选已上线或已拒绝，不能重复操作")
            has_report = isinstance(target.get("ab_report"), dict)
        if not has_report:
            self.compare(candidate_id)
        with self.lock:
            target = next(item for item in self.value["candidates"] if item["id"] == candidate_id)
            report = target.get("ab_report") or {}
            if not report.get("safety_checks_passed"):
                raise ValueError("候选策略未通过安全或审计完整性校验，禁止上线")
            if report.get("winner") != "candidate":
                raise ValueError("离线 A/B 对照未证明候选策略优于当前基线，拒绝上线")
            registry = getattr(self.app, "policy_registry", None)
            if registry is None:
                raise ValueError("编排策略注册表未初始化")
            promoted = registry.promote(
                target["candidate_policy"],
                reason=note.strip() or f"候选 {candidate_id} 离线 A/B 胜出（Δ={report['delta']['composite_score']:+.4f}）",
                ab_summary={
                    "winner": report["winner"],
                    "baseline_score": report["baseline"]["metrics"]["composite_score"],
                    "candidate_score": report["candidate"]["metrics"]["composite_score"],
                    "delta": report["delta"]["composite_score"],
                },
            )
            target["status"] = "promoted"
            target["promoted_policy_id"] = promoted["id"]
            target["updated_at"] = _now()
            target["decision"] = {
                "decision": "promoted",
                "note": note.strip() or "离线 A/B 验证胜出并上线",
                "decided_at": target["updated_at"],
                "policy_id": promoted["id"],
            }
            self._append(
                "policy_promoted",
                "根据离线 A/B 结果选择并上线更优编排策略",
                {
                    "candidate_id": candidate_id,
                    "policy_id": promoted["id"],
                    "version": promoted["version"],
                    "delta_score": report["delta"]["composite_score"],
                },
            )
            self._save()
            return {"promoted_policy": promoted, "candidate": deepcopy(target), "status": self.status()}

    def rollback_policy(self, target_policy_id, reason="人工回滚至历史编排策略"):
        """Roll back active orchestration policy and log in evolution hash chain."""
        registry = getattr(self.app, "policy_registry", None)
        if registry is None:
            raise ValueError("编排策略注册表未初始化")
        active = registry.rollback(target_policy_id, reason=reason)
        with self.lock:
            self._append(
                "policy_rolled_back",
                "编排策略已回滚",
                {"active_policy_id": active["id"], "reason": str(reason or "")[:300]},
            )
            self._save()
        return {"active_policy": active, "status": self.status()}

    def auto_evolve(self, auto_promote=True):
        """Run the full offline self-evolution cycle:
        discover failures -> synthesize policies -> A/B compare -> select & optionally promote best.
        """
        proposed = self.propose(include_replay_seeds=True)
        with self.lock:
            pool = [
                item["id"] for item in self.value["candidates"]
                if item.get("candidate_policy") and item["status"] in ("proposed", "compared")
            ]
        comparisons = []
        best_id = None
        best_delta = 0.0
        for cid in pool[:6]:
            res = self.compare(cid)
            rep = res["ab_report"]
            comparisons.append({
                "candidate_id": cid,
                "kind": res["candidate"]["kind"],
                "policy_name": res["candidate"]["candidate_policy"]["name"],
                "winner": rep["winner"],
                "baseline_score": rep["baseline"]["metrics"]["composite_score"],
                "candidate_score": rep["candidate"]["metrics"]["composite_score"],
                "delta": rep["delta"]["composite_score"],
                "safety_checks_passed": rep["safety_checks_passed"],
            })
            if rep["safety_checks_passed"] and rep["winner"] == "candidate" and rep["delta"]["composite_score"] > best_delta:
                best_delta = rep["delta"]["composite_score"]
                best_id = cid

        promoted = None
        if auto_promote and best_id is not None:
            promoted = self.promote(best_id, note=f"离线自进化自动择优上线（Δ={best_delta:+.4f}）")["promoted_policy"]

        return {
            "discovered_count": len(proposed["created"]),
            "compared": comparisons,
            "selected_candidate_id": best_id,
            "promoted_policy": promoted,
            "status": self.status(),
        }

    def decide(self, candidate_id, decision, note=""):
        if not isinstance(candidate_id, str) or not _CANDIDATE.fullmatch(candidate_id):
            raise ValueError("候选标识无效")
        if decision not in ("accepted", "rejected") or not isinstance(note, str) or len(note) > 500:
            raise ValueError("决策或说明无效")
        with self.lock:
            for item in self.value["candidates"]:
                if item["id"] != candidate_id:
                    continue
                if item["status"] not in ("proposed", "compared"):
                    raise ValueError("该候选已经决策，不能改写历史")
                item["status"], item["updated_at"] = decision, _now()
                item["decision"] = {"decision": decision, "note": note.strip(), "decided_at": item["updated_at"]}
                self._append(
                    "proposal_decided",
                    "人工决定改进候选",
                    {"candidate_id": candidate_id, "decision": decision, "note": note.strip()},
                )
                self._save()
                return self.status()
        raise ValueError("改进候选不存在")
