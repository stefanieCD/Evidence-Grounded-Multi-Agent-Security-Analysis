"""Portable audit of one alert, its explicit evidence references and analyst notes."""
import re
from copy import deepcopy

from . import __version__, gateway
from .alert_workbench import _alert_input, _stamp, _text, now, ID_RE, ALERT_STATES, MODEL_FORBIDDEN, AlertWorkbench
from .security import digest, ZERO_HASH
from .sources import SourceError

ACTIONS = {"open", "waiting", "escalated", "reviewed"}
MAX_DECISIONS = 40
INPUT_KEYS = ("external_id", "producer", "title", "severity", "observed_at", "description",
              "src_ip", "dst_ip", "protocol", "modbus", "references")
NOTE = "仅核对原告警、会话引用、研判摘要和人工记录的包内一致性。请另行核对采集来源和实际业务授权。"


def _review_key(review):
    """An optional model annotation does not replace the previously read local advice."""
    if not review:
        return None
    local = deepcopy(review)
    local.pop("digest", None)
    local.pop("model_reporter", None)
    local["roles"]["critic_agent"]["checks"]["model_used"] = False
    return digest(local)


def new_decision(alert, data):
    if not isinstance(data, dict) or set(data) != {"action", "note", "revision", "evidence_id"}:
        raise SourceError("复核记录需要操作、说明、记录版本和证据版本")
    action = data["action"]
    if not isinstance(action, str) or action not in ACTIONS:
        raise SourceError("请选择待复核、待补证、已转交或复核完成")
    note = _text(data["note"], "复核说明", 500)
    history = alert.get("decisions", [])
    revision = data["revision"]
    if type(revision) is not int or revision < 0:
        raise SourceError("记录版本必须是非负整数")
    anchor = (gateway.current_evidence(alert) or {}).get("analysis_id") or alert["input_sha256"]
    if data["evidence_id"] != anchor:
        raise SourceError("会话证据已更新，请刷新后核对新材料", 409)
    if revision != len(history):
        if (revision + 1 == len(history) and history[-1]["action"] == action
                and history[-1]["note"] == note and history[-1]["evidence_id"] == anchor):
            return None
        raise SourceError("已有更新的人工记录，请刷新后再提交", 409)
    if action == "reviewed" and not alert.get("review"):
        raise SourceError("完成复核前，请先读取当前版本的四个视图", 409)
    if len(history) >= MAX_DECISIONS:
        raise SourceError("这条告警已达到 40 条人工记录上限", 507)
    entry = {"seq": revision + 1, "timestamp": now(), "action": action, "note": note,
             "alert_id": alert["id"], "input_sha256": alert["input_sha256"], "evidence_id": anchor,
             "local_review_sha256": _review_key(alert.get("review")),
             "prev_hash": history[-1]["hash"] if history else ZERO_HASH}
    return {**entry, "hash": digest(entry)}


def _check_gateway(alert, origin):
    expected = {"feed_id", "event_sha256", "signature_id", "sensor_severity", "analysis_id",
                "raw_sha256", "alert_line", "flow_line", "flow_id"}
    if set(origin) != expected or not ID_RE.fullmatch(origin["analysis_id"]):
        raise ValueError("网关证据字段无效")
    if origin["feed_id"] is not None and not ID_RE.fullmatch(origin["feed_id"]):
        raise ValueError("网关来源编号无效")
    if any(not re.fullmatch("[a-f0-9]{64}", origin[k]) for k in ("raw_sha256", "event_sha256")):
        raise ValueError("网关摘要无效")
    if any(type(origin[key]) is not int or origin[key] < 1 for key in ("alert_line", "signature_id")):
        raise ValueError("网关告警行号或规则编号无效")
    if type(origin["sensor_severity"]) is not int or origin["sensor_severity"] < 0:
        raise ValueError("传感器级别无效")
    scope = "demo-suricata-eve" if alert.get("scenario_id") == "gateway_demo" else origin["feed_id"] or origin["raw_sha256"]
    if (alert["external_id"] != "eve-" + digest([scope, origin["event_sha256"]])
            or alert["producer"] != "Suricata EVE · " + scope[:12]
            or alert["severity"] != gateway.SEVERITIES.get(origin["sensor_severity"], "medium")):
        raise ValueError("网关事件与原始告警不一致")
    if origin["flow_id"] is None:
        if origin["flow_line"] is not None:
            raise ValueError("会话编号缺失")
    elif (not re.fullmatch("flow-[a-f0-9]{16}", origin["flow_id"])
          or type(origin["flow_line"]) is not int or origin["flow_line"] < 1
          or origin["flow_line"] == origin["alert_line"]):
        raise ValueError("独立会话行或编号无效")


def _check_review(alert, review, origin):
    if review is None:
        return
    if (review["schema"] != "agentguard.post_alert_review.v1"
            or review["digest"] != digest({k: v for k, v in review.items() if k != "digest"})):
        raise ValueError("研判摘要不一致")
    roles = review["roles"]
    expected = {"log_agent", "traffic_agent", "asset_agent", "protocol_agent", "critic_agent"}
    if set(roles) != expected or any(roles[k]["agent"] != k for k in expected):
        raise ValueError("缺少四视图或复核记录")
    refs = alert["references"]
    traffic = roles["traffic_agent"]
    log = roles["log_agent"]
    allowed_flows = [origin["flow_id"]] if origin and origin["flow_id"] else refs["flow_ids"]
    analysis_id = origin["analysis_id"] if origin and origin["flow_id"] else refs["traffic_analysis_id"]
    if ((traffic.get("traffic_analysis_id") is not None and traffic["traffic_analysis_id"] != analysis_id)
            or (log.get("analysis_id") is not None and log["analysis_id"] != refs["analysis_id"])
            or any(row["id"] not in allowed_flows for row in traffic["flows"])
            or any(row["id"] not in refs["record_ids"] for row in log["records"])):
        raise ValueError("研判读取了范围外的证据")
    if review["reporter_agent"]["assessment"] != "needs_human_review":
        raise ValueError("研判建议的人工复核标记无效")
    if origin and any(row.get("source_line") != origin["flow_line"] for row in traffic["flows"]):
        raise ValueError("会话引用行与网关窗口不一致")
    missing = [role for role in ("log_agent", "traffic_agent", "asset_agent", "protocol_agent")
               if roles[role]["status"] in ("partial", "unavailable")]
    if (roles["critic_agent"]["unresolved_roles"] != missing
            or review["outcome"] != ("partial" if missing else "complete")):
        raise ValueError("未解决的证据缺口与建议状态不一致")
    allowed = AlertWorkbench._citable(alert, review)
    for finding in review.get("model_reporter", {}).get("accepted", []):
        if (not isinstance(finding["evidence"], list) or not finding["evidence"]
                or not set(finding["evidence"]) <= allowed
                or finding["status"] != "verified_citations"
                or any(text in finding["claim"] + finding["check"] for text in MODEL_FORBIDDEN)):
            raise ValueError("模型解释的引用超出证据范围")


def check_alert(alert):
    if (alert["artifact_type"] != "external_alert" or not ID_RE.fullmatch(alert["id"])
            or type(alert.get("synthetic", False)) is not bool
            or (alert["review"] is not None and not isinstance(alert["review"], dict))
            or alert["status"] not in ALERT_STATES or (alert["status"] == "advised") != bool(alert["review"])):
        raise ValueError("原始告警结构无效")
    _stamp(alert["received_at"])
    _stamp(alert["updated_at"])
    original = {key: alert[key] for key in INPUT_KEYS}
    if _alert_input(original) != original or digest(original) != alert["input_sha256"]:
        raise ValueError("原始告警摘要不一致")
    origin, supplement = alert.get("gateway"), alert.get("supplement")
    if origin is not None:
        _check_gateway(alert, origin)
        refs = alert["references"]
        if (refs["flow_ids"] != ([origin["flow_id"]] if origin["flow_id"] else [])
                or refs["traffic_analysis_id"] != (origin["analysis_id"] if origin["flow_id"] else None)):
            raise ValueError("初次会话引用不一致")
    if supplement is not None:
        _check_gateway(alert, supplement)
        if (not origin or origin["flow_id"] or not supplement["flow_id"]
                or any(origin[k] != supplement[k] for k in ("feed_id", "event_sha256", "signature_id", "sensor_severity"))):
            raise ValueError("补充会话与初始事件不匹配")
        _stamp(alert["supplemented_at"])
    elif "previous_review" in alert:
        raise ValueError("缺少前后两版材料的关联")
    if "flow_review" in alert:
        link = alert["flow_review"]
        evidence = supplement or origin
        if (not evidence or not evidence["flow_id"] or set(link) != {"run_id", "analysis_id", "evidence_id"}
                or any(not ID_RE.fullmatch(v) for v in link.values())
                or link["evidence_id"] != evidence["analysis_id"]):
            raise ValueError("多角色任务与当前会话版本不一致")
    _check_review(alert, alert.get("previous_review"), origin)
    _check_review(alert, alert.get("review"), supplement or origin)
    history = alert.get("decisions", [])
    if not isinstance(history, list) or len(history) > MAX_DECISIONS:
        raise ValueError("人工记录数量无效")
    previous = ZERO_HASH
    for index, entry in enumerate(history, 1):
        anchor = (origin or {}).get("analysis_id") or alert["input_sha256"]
        if entry["evidence_id"] == anchor:
            review = alert.get("previous_review" if supplement else "review")
        elif supplement and entry["evidence_id"] == supplement["analysis_id"]:
            review = alert["review"]
        else:
            raise ValueError("人工记录的证据版本无效")
        if (entry["action"] not in ACTIONS or entry["seq"] != index or entry["alert_id"] != alert["id"]
                or entry["input_sha256"] != alert["input_sha256"] or entry["prev_hash"] != previous
                or entry["hash"] != digest({k: v for k, v in entry.items() if k != "hash"})
                or (entry["local_review_sha256"] is not None and entry["local_review_sha256"] != _review_key(review))
                or (entry["action"] == "reviewed" and not entry["local_review_sha256"])):
            raise ValueError("人工记录链或建议版本不一致")
        _text(entry["note"], "复核说明", 500)
        _stamp(entry["timestamp"])
        previous = entry["hash"]


def _check_run(alert, run):
    from .traffic_agents import verify as verify_traffic
    if not isinstance(run, dict) or run.get("status") not in ("completed", "degraded"):
        raise ValueError("多角色协作运行未完成")
    link = alert["flow_review"]
    selected = run["traffic_analysis"]
    evidence = gateway.current_evidence(alert)
    source = {"kind": "alert_flow_selection", "alert_id": alert["id"],
              "parent_sha256": evidence["raw_sha256"], "parent_flow_id": evidence["flow_id"],
              "source_lines": sorted([evidence["alert_line"], evidence["flow_line"]]),
              "event_sha256": evidence["event_sha256"]}
    if (run["id"] != link["run_id"] or run["mode"] != "demo" or selected["id"] != link["analysis_id"]
            or selected["parent_id"] != evidence["analysis_id"] or selected["source"] != source
            or selected["correlations"] or selected["result"]["coverage"]["accepted_records"] != 2
            or run["metrics"]["model_calls"] != 0 or not verify_traffic(run)["valid"]):
        raise ValueError("多角色任务未通过校验，或超出本条告警和会话范围")


def export(alert, run=None):
    check_alert(alert)
    body = {"artifact_type": "alert_review", "schema_version": 1, "app_version": __version__,
            "alert": alert, "exported_at": now()}
    if run and run.get("status") in ("completed", "degraded"):
        try:
            _check_run(alert, run)
        except (ValueError, KeyError, AttributeError, IndexError, TypeError, RecursionError, OverflowError):
            raise SourceError("关联任务无法通过校验，未导出复核包", 409) from None
        body["flow_run"] = run
    return {**body, "sha256": digest(body)}


def verify(bundle):
    errors = []
    count = 0
    note = NOTE
    try:
        if (set(bundle) - {"flow_run"} != {"artifact_type", "schema_version", "app_version", "alert", "exported_at", "sha256"}
                or bundle["artifact_type"] != "alert_review" or bundle["schema_version"] != 1
                or bundle["sha256"] != digest({k: v for k, v in bundle.items() if k != "sha256"})):
            raise ValueError("告警复核包格式或摘要不一致")
        _stamp(bundle["exported_at"])
        alert = bundle["alert"]
        check_alert(alert)
        count = 1 + len(alert.get("decisions", [])) + sum(bool(alert.get(k)) for k in ("supplement", "previous_review", "review"))
        if "flow_run" in bundle:
            _check_run(alert, bundle["flow_run"])
            count += len(bundle["flow_run"]["events"])
            note += " 已复核关联任务范围与事件链。"
        elif "flow_review" in alert:
            note += " 只含多角色任务编号，未包含或核验该任务事件链。"
    except (KeyError, ValueError, TypeError, AttributeError, RecursionError, OverflowError, IndexError) as exc:
        errors.append("告警复核包校验失败：" + str(exc)[:120])
    return {"valid": not errors, "errors": errors, "event_count": count, "note": note}

