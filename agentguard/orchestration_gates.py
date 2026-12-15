"""Explicit host-evaluated Admission & Exit/Migration Gates with 8KB context budget.

Two explicit gates govern multi-agent orchestration:
1. Admission Gate (准入): decides whether an upstream-screened alert or sealed
   evidence bundle enters multi-agent topology orchestration ("admit"), stays
   in deterministic sequential review ("stay_sequential"), or returns to the
   upstream tool ("reject_to_upstream").
2. Exit / Migration Gate (准出): decides whether orchestration output migrates
   back to the target workbench/tool ("migrate_to_tool"), stays in the
   orchestrator waiting for supplemental evidence ("hold_for_evidence"), or is
   returned to the upstream tool without migration ("return_to_upstream").

Raw traffic streams and unreferenced full logs never enter the agent context.
Only host-cropped structured evidence within the configured byte budget (default
8,192 bytes / 8KB) is passed to orchestration.
"""
from __future__ import annotations

from copy import deepcopy
import json

from .orchestration_policy import DEFAULT_CONTEXT_BUDGET_BYTES, default_policy

PRIORITY_RANK = {"P1": 3, "P2": 2, "P3": 1}
HIGH_SEVERITIES = {"high", "critical"}
WRITE_FUNCTIONS = {5, 6, 15, 16}


def _utf8_bytes(obj):
    return len(json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def estimate_context_capacity(sample_record_bytes=320, budget_bytes=DEFAULT_CONTEXT_BUDGET_BYTES, header_bytes=1200):
    """Order-of-magnitude estimate of how many short cited records fit inside budget."""
    usable = max(0, int(budget_bytes) - int(header_bytes))
    max_records = usable // max(64, int(sample_record_bytes))
    return {
        "budget_bytes": int(budget_bytes),
        "reserved_header_bytes": int(header_bytes),
        "assumed_record_bytes": int(sample_record_bytes),
        "estimated_max_cited_records": int(max_records),
        "note": "仅携带宿主裁剪后的短结构化引用，原始报文与全量日志留在工具侧。",
    }


def _compact_record(record):
    fields = record.get("fields") or {}
    short_fields = {}
    for key in list(fields)[:8]:
        val = fields[key]
        short_fields[key] = str(val)[:120] if isinstance(val, str) else val
    return {
        "id": record.get("id"),
        "line": record.get("line"),
        "host": record.get("host"),
        "timestamp_iso": record.get("timestamp_iso"),
        "service": record.get("service"),
        "kind": record.get("kind"),
        "fields": short_fields,
    }


def _compact_flow(flow):
    return {
        "id": flow.get("id"),
        "src_ip": flow.get("src_ip"),
        "src_port": flow.get("src_port"),
        "dst_ip": flow.get("dst_ip"),
        "dst_port": flow.get("dst_port"),
        "protocol": flow.get("protocol"),
        "start_time": flow.get("start_time"),
        "end_time": flow.get("end_time"),
        "bytes_to_server": flow.get("bytes_to_server"),
        "bytes_to_client": flow.get("bytes_to_client"),
    }


def crop_evidence_context(alert, role_views, budget_bytes=DEFAULT_CONTEXT_BUDGET_BYTES):
    """Deterministically project and crop alert + role views to stay <= budget_bytes."""
    budget = max(1024, min(32768, int(budget_bytes or DEFAULT_CONTEXT_BUDGET_BYTES)))
    views = role_views if isinstance(role_views, dict) else {
        v.get("agent", f"role_{i}"): v for i, v in enumerate(role_views or [])
    }
    raw_payload = {
        "alert": {k: alert.get(k) for k in ("id", "external_id", "producer", "title", "severity",
                                            "observed_at", "src_ip", "dst_ip", "protocol", "modbus", "description")
                  if alert.get(k) is not None},
        "roles": {
            "log_agent": {"status": (views.get("log_agent") or {}).get("status"),
                          "records": deepcopy((views.get("log_agent") or {}).get("records") or [])},
            "traffic_agent": {"status": (views.get("traffic_agent") or {}).get("status"),
                              "flows": deepcopy((views.get("traffic_agent") or {}).get("flows") or [])},
            "asset_agent": {
                "status": (views.get("asset_agent") or {}).get("status"),
                "source_asset": (views.get("asset_agent") or {}).get("source_asset"),
                "target_asset": (views.get("asset_agent") or {}).get("target_asset"),
                "authorization_relation": (views.get("asset_agent") or {}).get("authorization_relation"),
            },
            "protocol_agent": {
                "status": (views.get("protocol_agent") or {}).get("status"),
                "observations": (views.get("protocol_agent") or {}).get("observations") or [],
            },
        },
        "limitations": [item for v in views.values() if isinstance(v, dict) for item in (v.get("limitations") or [])],
    }
    raw_bytes = _utf8_bytes(raw_payload)
    orig_records = len(raw_payload["roles"]["log_agent"]["records"])
    orig_flows = len(raw_payload["roles"]["traffic_agent"]["flows"])
    omitted_fields = []
    truncated = False

    payload = deepcopy(raw_payload)
    if raw_bytes > budget:
        truncated = True
        # Step 1: Compact description and records/flows to structured essentials
        if "description" in payload["alert"] and len(str(payload["alert"]["description"])) > 160:
            payload["alert"]["description"] = str(payload["alert"]["description"])[:160]
            omitted_fields.append("alert.description_tail")
        payload["roles"]["log_agent"]["records"] = [_compact_record(r) for r in payload["roles"]["log_agent"]["records"]]
        payload["roles"]["traffic_agent"]["flows"] = [_compact_flow(f) for f in payload["roles"]["traffic_agent"]["flows"]]
        # Step 2: Compact asset objects to identity + zone + criticality
        for key in ("source_asset", "target_asset"):
            asset = payload["roles"]["asset_agent"].get(key)
            if isinstance(asset, dict):
                payload["roles"]["asset_agent"][key] = {
                    k: asset.get(k) for k in ("id", "name", "kind", "zone", "criticality") if asset.get(k) is not None
                }
        # Step 3: Iteratively drop tail records / flows until <= budget
        while _utf8_bytes(payload) > budget and len(payload["roles"]["log_agent"]["records"]) > 1:
            payload["roles"]["log_agent"]["records"].pop()
        while _utf8_bytes(payload) > budget and len(payload["roles"]["traffic_agent"]["flows"]) > 1:
            payload["roles"]["traffic_agent"]["flows"].pop()
        while _utf8_bytes(payload) > budget and len(payload["limitations"]) > 3:
            payload["limitations"].pop()
            if "limitations_tail" not in omitted_fields:
                omitted_fields.append("limitations_tail")
        if _utf8_bytes(payload) > budget and payload["roles"]["log_agent"]["records"]:
            payload["roles"]["log_agent"]["records"] = payload["roles"]["log_agent"]["records"][:1]
            payload["roles"]["log_agent"]["records"][0].pop("fields", None)
            omitted_fields.append("log_agent.fields")
        if _utf8_bytes(payload) > budget and "description" in payload["alert"]:
            payload["alert"].pop("description", None)
            omitted_fields.append("alert.description")

    cropped_bytes = _utf8_bytes(payload)
    kept_records = len(payload["roles"]["log_agent"]["records"])
    kept_flows = len(payload["roles"]["traffic_agent"]["flows"])
    return {
        "payload": payload,
        "raw_bytes": raw_bytes,
        "cropped_bytes": cropped_bytes,
        "budget_bytes": budget,
        "within_budget": cropped_bytes <= budget,
        "truncated": truncated,
        "kept_records": kept_records,
        "omitted_records": max(0, orig_records - kept_records),
        "kept_flows": kept_flows,
        "omitted_flows": max(0, orig_flows - kept_flows),
        "omitted_fields": omitted_fields,
        "capacity_estimate": estimate_context_capacity(budget_bytes=budget),
    }


def _gate_thresholds(policy):
    base = default_policy()["gate_thresholds"]
    if isinstance(policy, dict):
        merged = {**base, **(policy.get("gate_thresholds") or {})}
        collab_budget = (policy.get("collaboration") or {}).get("context_budget_bytes")
        if isinstance(collab_budget, int) and "context_budget_bytes" not in (policy.get("gate_thresholds") or {}):
            merged["context_budget_bytes"] = collab_budget
        return merged
    return base


def evaluate_admission(alert, role_views, incident=None, policy=None, budget_bytes=None):
    """Evaluate the explicit Admission Gate (准入) for an alert before multi-agent orchestration."""
    thresholds = _gate_thresholds(policy)
    budget = int(budget_bytes) if budget_bytes is not None else int(thresholds["context_budget_bytes"])
    views = role_views if isinstance(role_views, dict) else {
        v.get("agent", f"role_{i}"): v for i, v in enumerate(role_views or [])
    }

    # Predicate 1: Upstream alert exists with valid provenance fields
    p1 = bool(isinstance(alert, dict) and alert.get("producer") and alert.get("external_id") and alert.get("observed_at"))

    # Predicate 2: Sealed evidence witness is resolvable
    log_v = views.get("log_agent") or {}
    traffic_v = views.get("traffic_agent") or {}
    asset_v = views.get("asset_agent") or {}
    proto_v = views.get("protocol_agent") or {}
    has_log = bool(log_v.get("records")) and log_v.get("status") != "unavailable"
    has_flow = bool(traffic_v.get("flows")) and traffic_v.get("status") != "unavailable"
    has_gateway_flow = bool((alert.get("supplement") or alert.get("gateway") or {}).get("flow_id"))
    has_protocol = bool(proto_v.get("observations"))
    has_asset = bool(asset_v.get("source_asset") or asset_v.get("target_asset"))
    evidence_corrupted = any(v.get("status") == "unavailable" for v in (log_v, traffic_v))
    p2 = (has_log or has_flow or has_gateway_flow or (has_protocol and has_asset)) and not (
        evidence_corrupted and not (has_log or has_flow)
    )

    # Predicate 3: Escalation / risk trigger justifies multi-agent topology
    min_prio = thresholds.get("min_priority_for_admit", "P2")
    min_rank = PRIORITY_RANK.get(min_prio, 2)
    inc_prio = (incident or {}).get("priority")
    prio_trigger = bool(inc_prio and PRIORITY_RANK.get(inc_prio, 0) >= min_rank)
    sev_trigger = alert.get("severity") in HIGH_SEVERITIES
    write_trigger = (alert.get("modbus") or {}).get("function_code") in WRITE_FUNCTIONS
    relation = asset_v.get("authorization_relation")
    relation_trigger = relation in ("not_registered", "unknown")
    src_zone = (asset_v.get("source_asset") or {}).get("zone")
    dst_zone = (asset_v.get("target_asset") or {}).get("zone")
    cross_zone_trigger = bool(src_zone and dst_zone and src_zone != dst_zone)
    intel_trigger = bool((incident or {}).get("intel_hit"))
    chain_trigger = bool((incident or {}).get("on_attack_chain"))
    triggers = [
        name for name, hit in (
            ("高优先级事件", prio_trigger),
            ("高/严重级别告警", sev_trigger),
            ("写功能码操作", write_trigger),
            ("未登记或未知资产关系", relation_trigger),
            ("跨安全域访问", cross_zone_trigger),
            ("威胁情报命中", intel_trigger),
            ("多跳候选路径成员", chain_trigger),
        ) if hit
    ]
    p3 = (not thresholds.get("require_escalation_signal", True)) or bool(triggers)

    # Predicate 4: Missing-evidence ratio within acceptable threshold
    checked_roles = [v for v in (log_v, traffic_v, asset_v, proto_v) if v.get("status") not in (None, "not_requested")]
    missing_roles = [v.get("agent") for v in checked_roles if v.get("status") in ("partial", "unavailable")]
    missing_ratio = round(len(missing_roles) / len(checked_roles), 3) if checked_roles else 1.0
    max_missing = float(thresholds.get("max_missing_evidence_ratio", 0.5))
    p4 = bool(checked_roles) and missing_ratio <= max_missing

    # Predicate 5: Cropped structured context fits within 8KB budget
    cropped = crop_evidence_context(alert, views, budget_bytes=budget)
    p5 = cropped["within_budget"]

    predicates = [
        {
            "id": "P1_upstream_alert",
            "label": "上游首报存在",
            "passed": p1,
            "rule": "如果告警具备上游来源、外部编号与观测时间，则满足首报前提；不直接接入未筛选实时流。",
            "detail": f"来源={alert.get('producer') or '缺失'}，编号={alert.get('external_id') or '缺失'}",
        },
        {
            "id": "P2_evidence_resolvable",
            "label": "封存证据可定位",
            "passed": p2,
            "rule": "如果至少存在一条可校验的引用日志、独立流量会话或资产协议见证，则允许进入深度研判；否则退回上游补证。",
            "detail": f"日志={len(log_v.get('records') or [])}条，会话={len(traffic_v.get('flows') or [])}条，损坏视图={'有' if evidence_corrupted else '无'}",
        },
        {
            "id": "P3_escalation_signal",
            "label": "触发升级条件",
            "passed": p3,
            "rule": f"如果命中 {min_prio} 及以上优先级、高危告警、写操作、跨区、未登记关系、情报或路径，则启动多 Agent 拓扑；否则留在顺序研判。",
            "detail": "命中：" + "、".join(triggers) if triggers else "未命中升级信号（低风险常规事件）",
        },
        {
            "id": "P4_evidence_sufficiency",
            "label": "证据缺失比例可控",
            "passed": p4,
            "rule": f"如果缺失/不可用视图比例不超过 {int(max_missing * 100)}%，则值得编排；否则先留在顺序研判或补证。",
            "detail": f"缺失 {len(missing_roles)}/{len(checked_roles)}（{int(missing_ratio * 100)}%）",
        },
        {
            "id": "P5_context_budget",
            "label": "上下文预算合规（≤8KB）",
            "passed": p5,
            "rule": f"如果宿主裁剪后的结构化证据不超过 {budget} 字节，则允许送入编排；原始流量与全量日志一律留在工具侧。",
            "detail": f"原始 {cropped['raw_bytes']}B → 裁剪后 {cropped['cropped_bytes']}B / 预算 {budget}B",
        },
    ]

    if not p1 or not p2 or not p5 or evidence_corrupted and not (has_log or has_flow):
        decision = "reject_to_upstream"
        label = "退回上游工具（不准入）"
        recommended_topology = "none"
        summary = "缺少可校验的上游首报或引用证据（或裁剪后仍超预算），不启动多 Agent 编排，退回上游补齐材料。"
    elif not p3 or not p4:
        decision = "stay_sequential"
        label = "留在顺序视图研判"
        recommended_topology = "sequential_views"
        summary = "证据可定位，但未达到多 Agent 升级阈值或缺失比例偏高；保留在低开销四视图顺序研判即可。"
    else:
        decision = "admit"
        label = "准入多 Agent 拓扑编排"
        recommended_topology = (policy or {}).get("dependency_topology", "parallel_independent")
        summary = f"满足全部 5 项准入谓词（上下文 {cropped['cropped_bytes']}B ≤ {budget}B），准入多 Agent 拓扑编排。"

    return {
        "gate": "admission",
        "decision": decision,
        "label": label,
        "admitted": decision == "admit",
        "recommended_topology": recommended_topology,
        "triggers": triggers,
        "missing_ratio": missing_ratio,
        "predicates": predicates,
        "context_budget": {k: v for k, v in cropped.items() if k != "payload"},
        "summary": summary,
    }


def evaluate_exit(alert, review=None, run=None, policy=None):
    """Evaluate the explicit Exit / Migration Gate (准出) after review or orchestration."""
    # E1: Audit / digest integrity
    if run is not None:
        audit_ok = bool((run.get("audit") or {}).get("valid") is True)
        run_status = run.get("status")
        findings = run.get("findings") or []
        rejected = run.get("rejected_findings") or []
        unresolved = [
            t["id"] for t in (run.get("collaboration") or {}).get("tasks", [])
            if t.get("status") in ("failed", "blocked", "cancelled")
        ]
        all_verified = all(item.get("verified") is True for item in findings)
    else:
        audit_ok = bool(review and review.get("digest"))
        run_status = "completed" if review else "none"
        model_rep = (review or {}).get("model_reporter") or {}
        findings = model_rep.get("accepted") or []
        rejected = model_rep.get("rejected") or []
        unresolved = list(((review or {}).get("roles") or {}).get("critic_agent", {}).get("unresolved_roles") or [])
        all_verified = all(item.get("status") == "verified_citations" for item in findings)

    gateway_pending = bool(alert and alert.get("gateway") and not (alert.get("supplement") or alert.get("gateway") or {}).get("flow_id"))
    missing_evidence = []
    if gateway_pending:
        missing_evidence.append("等待与网关告警匹配的独立 EVE 会话记录")
    if review:
        for role_name in unresolved:
            role_obj = ((review.get("roles") or {}).get(role_name) or {})
            for lim in role_obj.get("limitations") or [f"{role_name} 视图不完整"]:
                if lim not in missing_evidence:
                    missing_evidence.append(lim)
    elif unresolved:
        missing_evidence.append("存在未完成或被阻塞的协作任务：" + "、".join(unresolved))

    e1 = audit_ok
    e2 = all_verified and not (run is not None and not findings and rejected and run_status != "completed")
    e3 = not gateway_pending and not unresolved
    e4 = run_status in ("completed", "degraded") and (review is not None or run is not None)

    predicates = [
        {
            "id": "E1_audit_integrity",
            "label": "哈希链与摘要完整",
            "passed": e1,
            "rule": "如果研判摘要或协作审计包通过内部一致性校验，则满足迁出完整性前提；否则退回上游。",
            "detail": "校验通过" if e1 else "缺少有效摘要或审计校验失败",
        },
        {
            "id": "E2_host_verified",
            "label": "宿主引用核验通过",
            "passed": e2,
            "rule": "如果所有保留结论均通过宿主证据核验且不含越权/处置断言，则允许迁出；否则拒绝迁出。",
            "detail": f"保留 {len(findings)} 项已核验条目，拦截 {len(rejected)} 项不合格候选",
        },
        {
            "id": "E3_evidence_complete",
            "label": "关键证据无悬缺",
            "passed": e3,
            "rule": "如果无待补独立会话且无未解决角色/任务缺口，则直接迁出交回工具；否则留在编排侧待补证。",
            "detail": "证据视图与协作任务均已闭合" if e3 else "存在缺口：" + "；".join(missing_evidence[:3]),
        },
        {
            "id": "E4_usable_output",
            "label": "产出有效只读建议",
            "passed": e4,
            "rule": "如果流程正常结束并生成结构化只读建议与限制说明，则可交回工作台；取消或异常中止退回上游。",
            "detail": f"运行状态={run_status}",
        },
    ]

    migration_packet = None
    if not e1 or not e2 or not e4:
        decision = "return_to_upstream"
        label = "退回上游（不迁出）"
        summary = "完整性校验未通过、运行中止或无有效宿主核验输出；不向目标工具迁出结论，退回上游复查。"
    elif not e3:
        decision = "hold_for_evidence"
        label = "留在编排侧（待补证）"
        summary = "已有阶段性核验记录，但仍存在证据缺口或待补会话；保留在编排侧待补证后再决定迁出。"
    else:
        decision = "migrate_to_tool"
        label = "准出迁回目标工具"
        summary = "完整性、宿主核验与证据闭合均通过；生成只读建议迁出包，可安全交回工单/告警工作台。"
        migration_packet = {
            "schema": "agentguard.migration_packet.v1",
            "alert_id": alert.get("id") if isinstance(alert, dict) else None,
            "policy_id": (policy or {}).get("id", "POL-baseline-v1"),
            "assessment": "needs_human_review",
            "verified_count": len(findings),
            "rejected_count": len(rejected),
            "review_digest": (review or {}).get("digest"),
            "run_id": (run or {}).get("id"),
            "read_only": True,
            "note": "仅迁移宿主核验的只读建议、证据引用与限制说明，不包含自动处置命令。",
        }

    return {
        "gate": "exit",
        "decision": decision,
        "label": label,
        "migrated": decision == "migrate_to_tool",
        "missing_evidence": missing_evidence,
        "migration_packet": migration_packet,
        "predicates": predicates,
        "summary": summary,
    }


def evaluate_run_admission(evidence_views, policy=None, budget_bytes=None):
    """Lightweight Admission Gate for MultiAgentRunner evidence bundles."""
    thresholds = _gate_thresholds(policy)
    budget = int(budget_bytes) if budget_bytes is not None else int(thresholds["context_budget_bytes"])
    items = list(evidence_views.values()) if isinstance(evidence_views, dict) else list(evidence_views or [])
    raw_bytes = _utf8_bytes(items)
    cropped_items = deepcopy(items)
    truncated = False
    while _utf8_bytes(cropped_items) > budget and len(cropped_items) > 1:
        truncated = True
        cropped_items.pop()
    cropped_bytes = _utf8_bytes(cropped_items)
    has_evidence = bool(items)
    within_budget = cropped_bytes <= budget
    admitted = has_evidence and within_budget
    return {
        "gate": "admission",
        "decision": "admit" if admitted else ("reject_to_upstream" if not has_evidence else "stay_sequential"),
        "admitted": admitted,
        "evidence_count": len(items),
        "raw_bytes": raw_bytes,
        "cropped_bytes": cropped_bytes,
        "budget_bytes": budget,
        "truncated": truncated,
        "within_budget": within_budget,
        "summary": (
            f"已准入多 Agent 状态图编排（{len(items)} 条投影证据，{cropped_bytes}B / 预算 {budget}B）。"
            if admitted else "未通过运行准入检查（无有效证据或超出上下文预算）。"
        ),
    }


def evaluate_run_exit(run_bundle, policy=None):
    """Exit / Migration Gate evaluated at the end of a MultiAgentRunner graph run."""
    status = run_bundle.get("status")
    findings = run_bundle.get("findings") or []
    rejected = run_bundle.get("rejected_findings") or []
    tasks = (run_bundle.get("collaboration") or {}).get("tasks") or []
    failed_tasks = [t["id"] for t in tasks if t.get("status") in ("failed", "blocked", "cancelled")]
    all_verified = all(f.get("verified") is True for f in findings)
    if status in ("failed", "cancelled") or not all_verified:
        decision = "return_to_upstream"
        summary = "运行异常中止或存在未核验项，退回上游不迁出。"
    elif failed_tasks or status == "degraded":
        decision = "hold_for_evidence"
        summary = f"存在降级或未完成任务（{len(failed_tasks)} 项），建议补证复核后再迁出。"
    else:
        decision = "migrate_to_tool"
        summary = f"全部任务完成且 {len(findings)} 项发现均通过宿主核验（拦截 {len(rejected)} 项），准出交回工作台。"
    return {
        "gate": "exit",
        "decision": decision,
        "migrated": decision == "migrate_to_tool",
        "verified_findings": len(findings),
        "rejected_findings": len(rejected),
        "failed_tasks": failed_tasks,
        "policy_id": (policy or {}).get("id", "POL-baseline-v1"),
        "summary": summary,
    }
