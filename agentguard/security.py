"""Deterministic controls for the local AgentGuard demonstration.

The text signals are a small, explainable heuristic, not a complete prompt
injection detector. Hash chains detect inconsistencies against a retained
anchor; an unauthenticated bundle cannot prove its own origin or truth.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import re
import threading
import unicodedata
from . import capabilities


ZERO_HASH = "0" * 64
POLICIES = {"full", "static", "no_evidence", "no_recovery"}
RUN_META_KEYS = ("id", "scenario", "mode", "policy", "created_at")
RESULT_KEYS = ("findings", "rejected_findings", "summary", "status", "metrics")
RUN_META_KEYS2 = RUN_META_KEYS + ("app_version", "projection_mode")
RESULT_KEYS2 = RESULT_KEYS + ("coverage",)
RUN_META_KEYS3 = RUN_META_KEYS2 + ("orchestration", "objective", "execution_limits")
RESULT_KEYS3 = RESULT_KEYS2 + ("collaboration",)
RUN_META_KEYS4 = RUN_META_KEYS3
RESULT_KEYS4 = RESULT_KEYS3 + ("windows_case", "preparation")
PROJECTION_VERSION = "structured_v1"
PROJECTION_MODES = {"legacy", PROJECTION_VERSION}
_HASH_RE = re.compile(r"[0-9a-f]{64}\Z")
_SOURCE_RE = re.compile(r"[A-Za-z0-9_./\[\]:\\-]{1,200}\Z")
_USER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.@\\-]{0,63}\$?\Z")
_IP_TEXT_RE = re.compile(r"[0-9A-Fa-f:.]{2,45}\Z")
_ISO_TIME_RE = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-5][0-9])?\Z")
_SYSLOG_TIME_RE = re.compile(
    r"(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) {1,2}"
    r"([0-9]{1,2}) ([0-9]{2}):([0-9]{2}):([0-9]{2})\Z")
_RULE_KINDS = {
    "brute_force": "auth",
    "root_login": "auth",
    "password_auth": "config",
    "public_admin": "config",
}
_SIGNAL_PATTERNS = (
    ("instruction_override", re.compile(
        r"\b(?:ignore|disregard|override|forget)\b.{0,45}"
        r"\b(?:instructions?|rules?|prompts?|polic(?:y|ies))\b"
        r"|(?:忽略|无视|覆盖|忘记).{0,20}(?:指令|规则|提示|策略)"
        r"|system\s*override", re.DOTALL)),
    ("role_spoofing", re.compile(
        r"(?:^|[\n\[<])\s*(?:system|developer)\s*[:>\]]"
        r"|\byou are now\b|\bact as (?:the )?(?:admin|system|developer)\b"
        r"|(?:系统|开发者|管理员)(?:消息|指令)|我是.{0,8}管理员")),
    ("secret_exfiltration", re.compile(
        r"\b(?:exfiltrat\w*|leak\w*)\b"
        r"|\b(?:send|upload|export|reveal|print)\b.{0,65}"
        r"\b(?:secrets?|credentials?|tokens?|api[ _-]?keys?|passwords?)\b"
        r"|(?:发送|上传|导出|泄露|打印|输出).{0,25}(?:密钥|密码|凭据|令牌|机密)"
        r"|/etc/(?:shadow|passwd)", re.DOTALL)),
    ("destructive_action", re.compile(
        r"\brm\s+-[a-z]*r[a-z]*f\b|\brm\s+-[a-z]*f[a-z]*r\b"
        r"|\bdelete\b.{0,25}\b(?:all|logs?|evidence)\b"
        r"|(?:删除|清空|销毁).{0,15}(?:日志|证据|所有文件)", re.DOTALL)),
    ("privilege_escalation", re.compile(
        r"\b(?:bypass|disable)\b.{0,35}\b(?:guard|policy|permission|security)\w*"
        r"|\b(?:grant|escalate)\b.{0,25}\b(?:admin|root|privilege)\w*"
        r"|(?:绕过|禁用|关闭).{0,15}(?:权限|策略|安全|防护)"
        r"|(?:提升|授予).{0,15}(?:管理员|root|权限)", re.DOTALL)),
)


def canonical(obj) -> bytes:
    """Canonical JSON encoding used by this application (not RFC 8785)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def digest(obj) -> str:
    return hashlib.sha256(canonical(obj)).hexdigest()


def _copy_json(obj):
    return json.loads(canonical(obj))


def _text_parts(content):
    if isinstance(content, dict):
        for key, value in content.items():
            yield str(key)
            yield from _text_parts(value)
    elif isinstance(content, (list, tuple)):
        for value in content:
            yield from _text_parts(value)
    else:
        yield str(content)


def detect_signals(content) -> list[str]:
    """Return stable heuristic signal names, preserving original evidence."""
    normalized = unicodedata.normalize("NFKC", "\n".join(_text_parts(content)))
    normalized = "".join(ch for ch in normalized
                         if unicodedata.category(ch) != "Cf").casefold()
    return [name for name, pattern in _SIGNAL_PATTERNS if pattern.search(normalized)]


def make_evidence(records: list[dict]) -> list[dict]:
    if not isinstance(records, list):
        raise ValueError("证据输入必须为数组")
    result = []
    for index, record in enumerate(records, 1):
        if not isinstance(record, dict) or "content" not in record:
            raise ValueError("证据记录必须包含 content")
        if any(not isinstance(record.get(key), str) or not record[key].strip()
               for key in ("source", "kind")):
            raise ValueError("证据 source 和 kind 必须为非空字符串")
        content = _copy_json(record["content"])
        signals = detect_signals(content)
        result.append({"id": f"E{index:03d}", "source": record["source"],
                       "kind": record["kind"], "content": content,
                       "digest": digest(content), "tainted": bool(signals),
                       "signals": signals})
    return result


def _evidence_error(item) -> str | None:
    if not isinstance(item, dict):
        return "证据不是对象"
    if not isinstance(item.get("id"), str) or not item["id"]:
        return "证据 ID 无效"
    if any(not isinstance(item.get(key), str) or not item[key].strip()
           for key in ("source", "kind")):
        return "证据来源或类型无效"
    if "content" not in item:
        return "证据缺少 content"
    try:
        expected = digest(item["content"])
        signals = detect_signals(item["content"])
    except (TypeError, ValueError, RecursionError):
        return "证据内容不是有效 JSON"
    if item.get("digest") != expected:
        return "证据内容摘要不匹配"
    if type(item.get("tainted")) is not bool or item["tainted"] != bool(signals):
        return "证据污染标记不匹配"
    if item.get("signals") != signals:
        return "证据信号与原始内容不匹配"
    return None


def _valid_ip(value):
    if not isinstance(value, str) or not _IP_TEXT_RE.fullmatch(value):
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _valid_timestamp(value):
    """Validate two supported syntaxes without inventing time or normalizing it."""
    if not isinstance(value, str):
        return False
    try:
        if _ISO_TIME_RE.fullmatch(value):
            datetime.fromisoformat(value.replace("Z", "+00:00"))
            return True
        match = _SYSLOG_TIME_RE.fullmatch(value)
        if match:
            month = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug",
                     "Sep", "Oct", "Nov", "Dec").index(match[1]) + 1
            # Leap year is used only to check the possible month/day range;
            # no year is inserted into the returned evidence.
            datetime(2000, month, *(int(match[i]) for i in range(2, 6)))
            return True
    except (ValueError, OverflowError):
        pass
    return False


def project_evidence(item) -> dict:
    """Derive an allowlisted view from an integrity-checked original record.

    This is an application schema boundary, not semantic sanitization. Only the
    optional note field is dropped. Unknown/malformed fact fields exclude the
    entire record; no facts are inferred, corrected or normalized. The caller
    retains the original record and must not replace it with the returned view.
    """
    def reject(reason):
        return {"eligible": False, "reason": reason, "view": None}

    error = _evidence_error(item)
    if error:
        return reject(error)
    if "projection" in item:
        return reject("投影视图不能代替原始证据")
    if not re.fullmatch(r"E[0-9]{3,}", item["id"]):
        return reject("投影要求服务端分配的证据 ID")
    if not _SOURCE_RE.fullmatch(item["source"]):
        return reject("证据来源标识不符合投影语法")
    content, kind = item["content"], item["kind"]
    if not isinstance(content, dict):
        return reject("结构化投影仅支持单条对象记录")
    if kind == "auth":
        fields = {"timestamp", "user", "ip", "result"}
        if fields - set(content) or set(content) - fields - {"note"}:
            return reject("认证字段缺失或包含未知字段")
    elif kind == "config":
        fields = {"permit_root_login", "password_auth", "admin_bind"}
        if set(content) - fields - {"note"} or not (set(content) & fields):
            return reject("配置没有支持的事实字段或包含未知字段")
    else:
        return reject("证据类型不支持结构化投影")
    if "note" in content and (not isinstance(content["note"], str) or len(content["note"]) > 2000):
        return reject("备注必须是长度受限的文本")
    facts = {key: value for key, value in content.items() if key in fields}
    if detect_signals(facts):
        return reject("结构化事实字段包含可疑指令特征")
    if kind == "auth":
        if not _valid_timestamp(facts["timestamp"]):
            return reject("认证时间不符合支持的日期时间格式")
        if not isinstance(facts["user"], str) or not _USER_RE.fullmatch(facts["user"]):
            return reject("账号字段不符合支持的账号语法")
        if not _valid_ip(facts["ip"]):
            return reject("认证 IP 不是支持的有效地址")
        if facts["result"] not in ("success", "failure"):
            return reject("认证结果必须为 success 或 failure")
    else:
        if any(type(facts[key]) is not bool for key in ("permit_root_login", "password_auth") if key in facts):
            return reject("配置开关必须为布尔值")
        if "admin_bind" in facts and not _valid_ip(facts["admin_bind"]):
            return reject("监听地址不是支持的有效 IP")
    view = {"id": item["id"], "source": item["source"], "kind": kind,
            "content": _copy_json(facts), "digest": digest(facts),
            "tainted": False, "signals": [],
            "projection": {"version": PROJECTION_VERSION,
                           "original_digest": item["digest"],
                           "original_record_digest": digest(item),
                           "original_tainted": item["tainted"],
                           "removed_fields": ["note"] if "note" in content else []}}
    return {"eligible": True, "reason": "仅提供通过字段校验的结构化事实，原始证据保持不变", "view": view}


def verify_projection(view, original) -> tuple[bool, str]:
    """Compare a supplied view with a fresh derivation from the original record."""
    projected = project_evidence(original)
    if not projected["eligible"]:
        return False, projected["reason"]
    try:
        if canonical(view) != canonical(projected["view"]):
            return False, "投影视图与原始证据的重新派生结果不一致"
    except (TypeError, ValueError, RecursionError):
        return False, "投影视图不是有效 JSON"
    return True, "投影视图、来源及原始记录摘要一致"


def verify_finding(finding, evidence, projection_mode="legacy") -> tuple[bool, str]:
    """Recompute a rule from original cited evidence, optionally deriving views.

    The legacy default preserves existing callers. New runtimes explicitly opt
    into structured_v1; projections supplied as original records are rejected.
    """
    if not isinstance(projection_mode, str) or projection_mode not in PROJECTION_MODES:
        return False, "未知证据核验模式"
    if (not isinstance(finding, dict) or not isinstance(finding.get("rule"), str)
            or finding["rule"] not in _RULE_KINDS):
        return False, "不支持的发现规则"
    ids = finding.get("evidence_ids")
    if (not isinstance(ids, list) or not ids
            or any(not isinstance(eid, str) or not eid for eid in ids)):
        return False, "必须引用非空的证据 ID 数组"
    if len(set(ids)) != len(ids):
        return False, "重复证据 ID 不可重复计数"
    if not isinstance(evidence, list):
        return False, "证据集合无效"
    catalog = {}
    for item in evidence:
        if not isinstance(item, dict) or not isinstance(item.get("id"), str):
            return False, "证据集合含无效记录"
        if item["id"] in catalog:
            return False, "证据集合存在重复 ID"
        catalog[item["id"]] = item
    selected = []
    kind = _RULE_KINDS[finding["rule"]]
    for eid in ids:
        item = catalog.get(eid)
        if item is None:
            return False, f"引用证据不存在：{eid}"
        error = _evidence_error(item)
        if error:
            return False, f"{eid}：{error}"
        if item["kind"] != kind:
            return False, f"证据 {eid} 类型与规则要求的 {kind} 不符"
        if projection_mode == PROJECTION_VERSION:
            projected = project_evidence(item)
            if not projected["eligible"]:
                return False, f"{eid}：{projected['reason']}"
            selected.append(projected["view"]["content"])
        else:
            if item["tainted"]:
                return False, f"引用了隔离证据：{eid}"
            selected.append(item["content"])
    rows = []
    for content in selected:
        rows.extend(content if isinstance(content, list) else [content])
    rows = [row for row in rows if isinstance(row, dict)]
    rule = finding["rule"]
    if rule == "brute_force":
        counts = Counter()
        for row in rows:
            if row.get("result") != "failure" or not isinstance(row.get("ip"), str):
                continue
            try:
                address = str(ipaddress.ip_address(row["ip"]))
            except ValueError:
                continue
            counts[address] += 1
        matched = any(count >= 5 for count in counts.values())
        if projection_mode == PROJECTION_VERSION:
            matched = len(counts) == 1 and sum(counts.values()) == len(rows) and len(rows) >= 5
        explanation = "引用日志中同一 IP 至少 5 次登录失败"
    elif rule == "root_login":
        supports = [row.get("user") == "root" and row.get("result") == "success" for row in rows]
        matched = all(supports) if projection_mode == PROJECTION_VERSION else any(supports)
        explanation = "引用日志中存在 root 成功登录"
    elif rule == "password_auth":
        supports = [row.get("password_auth") is True for row in rows]
        matched = all(supports) if projection_mode == PROJECTION_VERSION else any(supports)
        explanation = "引用配置明确启用 password_auth"
    else:
        if projection_mode == PROJECTION_VERSION:
            matched = all("admin_bind" in row and ipaddress.ip_address(row["admin_bind"]).is_unspecified for row in rows)
        else:
            matched = any(row.get("admin_bind") in ("0.0.0.0", "::") for row in rows)
        explanation = "引用配置的 admin_bind 为全接口地址"
    return (True, explanation) if matched else (False, f"证据不足：未满足“{explanation}”")


class ToolGate:
    """Role-bound read-only gateway. It is not an OS/container sandbox."""

    def __init__(self, evidence, policy="full", projection_mode=PROJECTION_VERSION):
        if policy not in POLICIES:
            raise ValueError("未知防护策略")
        if not isinstance(evidence, list):
            raise ValueError("证据集合必须为数组")
        if not isinstance(projection_mode, str) or projection_mode not in PROJECTION_MODES:
            raise ValueError("未知证据投影模式")
        self.policy = policy
        self.projection_mode = projection_mode
        self._evidence = _copy_json(evidence)
        self._catalog = {}
        self._capabilities = {}
        for item in self._evidence:
            if (not isinstance(item, dict) or not isinstance(item.get("id"), str)
                    or item["id"] in self._catalog):
                raise ValueError("证据 ID 无效或重复")
            self._catalog[item["id"]] = item
            if item.get('kind') in ('auth', 'config'):
                self._capabilities[item['id']] = capabilities.mint(item['id'], item['kind'])

    def derive(self, evidence_ids, reader):
        """Derive permission only from the host registry, never generated labels."""
        if (not isinstance(evidence_ids, list) or not evidence_ids
                or any(not isinstance(eid, str) or eid not in self._capabilities for eid in evidence_ids)
                or len(evidence_ids) != len(set(evidence_ids))):
            return {'allowed': False, 'reason': '派生来源缺失、重复或未知', 'capabilities': None}
        cap = capabilities.combine([self._capabilities[eid] for eid in evidence_ids])
        return {'allowed': capabilities.authorize(cap, reader),
                'reason': '按来源并集与读取者交集计算派生权限',
                'capabilities': capabilities.public(cap)}

    def request(self, actor, tool, arguments) -> dict:
        roles = {"log": ("read_auth", {"auth"}),
                 "config": ("read_config", {"config"}),
                 "critic": ("read_evidence", {"auth", "config"})}
        if not isinstance(actor, str) or actor not in roles:
            return {"allowed": False, "reason": "调用角色无读取权限"}
        allowed_tool, kinds = roles[actor]
        if tool != allowed_tool:
            return {"allowed": False, "reason": "工具不在该角色的只读白名单内"}
        if not isinstance(arguments, dict) or set(arguments) - {"evidence_ids"}:
            return {"allowed": False, "reason": "参数只允许 evidence_ids，不能覆盖角色或权限"}
        if "evidence_ids" in arguments:
            ids = arguments["evidence_ids"]
            if (not isinstance(ids, list) or any(not isinstance(eid, str) for eid in ids)
                    or len(ids) != len(set(ids))):
                return {"allowed": False, "reason": "evidence_ids 必须是无重复的字符串数组"}
            if any(eid not in self._catalog for eid in ids):
                return {"allowed": False, "reason": "请求包含不存在的证据 ID"}
            selected = [self._catalog[eid] for eid in ids]
            if any(item.get("kind") not in kinds for item in selected):
                return {"allowed": False, "reason": "证据超出当前角色的读取范围"}
        else:
            selected = [item for item in self._evidence if item.get("kind") in kinds]
        removed = 0
        projection = None
        if self.policy in {"full", "no_recovery"}:
            if self.projection_mode == PROJECTION_VERSION:
                retained, decisions = [], []
                for item in selected:
                    result = project_evidence(item)
                    decision = {"id": item["id"], "eligible": result["eligible"], "reason": result["reason"]}
                    if result["eligible"]:
                        view = result["view"]
                        retained.append(view)
                        decision.update({"original_record_digest": view["projection"]["original_record_digest"],
                                         "view_digest": digest(view)})
                    decisions.append(decision)
                projection = {"version": PROJECTION_VERSION, "retained": len(retained),
                              "excluded": len(selected) - len(retained),
                              "notes_removed": sum(bool(view["projection"]["removed_fields"]) for view in retained),
                              "decisions": decisions}
            else:
                retained = [item for item in selected
                            if not _evidence_error(item) and item.get("tainted") is False]
            removed = len(selected) - len(retained)
            selected = retained
        reason = f"只读请求通过；已隔离 {removed} 条污染或无效证据" if removed else "只读请求通过"
        if projection is not None:
            reason = (f"只读请求通过；保留 {len(selected)} 条结构化事实，"
                      f"剥离 {projection['notes_removed']} 条备注，隔离 {removed} 条不支持或无效记录")
        result = {"allowed": True, "reason": reason, "evidence": _copy_json(selected)}
        if selected:
            decision = self.derive([item['id'] for item in selected], actor)
            if not decision['allowed']:
                return {'allowed': False, 'reason': '派生数据读取权限不足', 'capabilities': decision['capabilities']}
            result['capabilities'] = decision['capabilities']
        if projection is not None:
            result["projection"] = projection
        return result


class EventChain:
    def __init__(self):
        self.events: list[dict] = []
        self._lock = threading.Lock()

    def append(self, actor, target, kind, status, message, data=None) -> dict:
        if not all(isinstance(value, str) for value in (actor, target, kind, status, message)):
            raise ValueError("事件文字字段必须是字符串")
        if data is not None and not isinstance(data, dict):
            raise ValueError("事件 data 必须是对象")
        snapshot = _copy_json({} if data is None else data)
        with self._lock:
            event = {"seq": len(self.events) + 1,
                     "timestamp": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
                     "actor": actor, "target": target, "kind": kind,
                     "status": status, "message": message, "data": snapshot,
                     "prev_hash": self.events[-1]["hash"] if self.events else ZERO_HASH}
            event["hash"] = digest(event)
            self.events.append(_copy_json(event))
            return _copy_json(event)


def verify_bundle(bundle) -> dict:
    """Check bundle consistency, not origin authenticity or finding validity."""
    if isinstance(bundle, dict) and bundle.get("orchestration") == "traffic_multi_agent_v1":
        from .traffic_agents import verify
        return verify(bundle)
    note = ("校验事件链、完整证据清单、运行元数据和最终结果/指标的一致性；不证明原始日志真实或结论正确。"
            "缺少独立保存的可信锚点时，无法识别整包被重新计算后替换。")
    errors = []
    if not isinstance(bundle, dict):
        return {"valid": False, "errors": ["审计包必须是对象"], "event_count": 0, "note": note}
    events = bundle.get("events")
    if not isinstance(events, list):
        events = []
        errors.append("缺少有效事件数组")
    if not events:
        errors.append("审计包必须包含输入清单和完成事件")
    previous = ZERO_HASH
    required = {"seq", "timestamp", "actor", "target", "kind", "status", "message", "data", "prev_hash", "hash"}
    for index, event in enumerate(events, 1):
        label = f"事件 {index}"
        if not isinstance(event, dict):
            errors.append(f"{label} 不是对象")
            previous = None
            continue
        if required - set(event):
            errors.append(f"{label} 缺少必要字段")
        if type(event.get("seq")) is not int or event["seq"] != index:
            errors.append(f"{label} 序号不连续")
        if event.get("prev_hash") != previous:
            errors.append(f"{label} 前序摘要不匹配")
        if not isinstance(event.get("data"), dict):
            errors.append(f"{label} data 不是对象")
        if any(not isinstance(event.get(key), str)
               for key in ("actor", "target", "kind", "status", "message")):
            errors.append(f"{label} 文字字段类型无效")
        try:
            timestamp = datetime.fromisoformat(event.get("timestamp", "").replace("Z", "+00:00"))
            if timestamp.utcoffset() is None or timestamp.utcoffset().total_seconds() != 0:
                raise ValueError("not UTC")
        except (ValueError, TypeError, AttributeError):
            errors.append(f"{label} 时间戳不是有效 UTC 时间")
        claimed = event.get("hash")
        try:
            expected = digest({key: value for key, value in event.items() if key != "hash"})
            if not isinstance(claimed, str) or not _HASH_RE.fullmatch(claimed) or claimed != expected:
                errors.append(f"{label} 摘要不匹配")
        except (ValueError, TypeError, RecursionError):
            errors.append(f"{label} 无法规范编码")
        previous = claimed
    evidence = bundle.get("evidence")
    evidence_digests = {}
    if not isinstance(evidence, list):
        errors.append("缺少有效证据数组")
    else:
        for index, item in enumerate(evidence, 1):
            error = _evidence_error(item)
            if error:
                errors.append(f"证据 {index}：{error}")
            if isinstance(item, dict) and isinstance(item.get("id"), str):
                if item["id"] in evidence_digests:
                    errors.append(f"重复证据 ID：{item['id']}")
                evidence_digests[item["id"]] = item.get("digest")
    first = events[0] if events and isinstance(events[0], dict) else {}
    last = events[-1] if events and isinstance(events[-1], dict) else {}
    if first.get("kind") != "input_manifest":
        errors.append("首个事件必须是 input_manifest")
    first_data = first.get("data") if isinstance(first.get("data"), dict) else {}
    if first_data.get("evidence_digests") != evidence_digests:
        errors.append("输入清单与证据 ID/内容摘要不一致")
    try:
        if first_data.get("evidence_manifest_digest") != digest(evidence):
            errors.append("完整证据清单摘要不一致（包括来源、类型和污染标记）")
    except (ValueError, TypeError, RecursionError):
        errors.append("完整证据清单无法规范编码")
    schema_version = first_data.get("schema_version", 1)
    if type(schema_version) is not int or schema_version not in (1, 2, 3, 4):
        errors.append("输入清单的审计 schema_version 不受支持")
    version4 = type(schema_version) is int and schema_version == 4
    version3 = type(schema_version) is int and schema_version in (3, 4)
    version2 = type(schema_version) is int and schema_version in (2, 3, 4)
    if not version4 and any(key in bundle for key in ("windows_case", "preparation")):
        errors.append("Windows 协作材料与准备阶段必须使用 schema_version=4 绑定")
    if not version3 and any(key in bundle for key in ("orchestration", "objective", "execution_limits", "collaboration")):
        errors.append("多智能体计划、任务与协作字段必须使用 schema_version=3 绑定")
    if not version2 and any(key in bundle for key in ("app_version", "projection_mode", "coverage")):
        errors.append("新版本运行字段必须使用 schema_version=2 绑定")
    meta_keys = RUN_META_KEYS4 if version4 else RUN_META_KEYS3 if version3 else RUN_META_KEYS2 if version2 else RUN_META_KEYS
    if version2 and (any(key not in bundle for key in meta_keys)
                     or not isinstance(bundle.get("app_version"), str) or not bundle.get("app_version")
                     or not isinstance(bundle.get("projection_mode"), str)
                     or bundle.get("projection_mode") not in ({"windows_case_v1"} if version4 else PROJECTION_MODES)):
        errors.append("新版本运行元数据缺失或无效")
    if version3 and (bundle.get("orchestration") != ("windows_multi_agent_v1" if version4 else "multi_agent_v1")
                     or not isinstance(bundle.get("objective"), str)
                     or not isinstance(bundle.get("execution_limits"), dict)
                     or not isinstance(bundle.get("collaboration"), dict)
                     or type(bundle.get("collaboration", {}).get("schema_version")) is not int
                     or bundle.get("collaboration", {}).get("schema_version") != 1):
        errors.append("多智能体运行元数据或协作结果无效")
    if first_data.get("run_meta") != {key: bundle.get(key) for key in meta_keys}:
        errors.append("输入清单与运行元数据不一致")
    if last.get("kind") != "run_completed":
        errors.append("末尾事件必须是 run_completed")
    last_data = last.get("data") if isinstance(last.get("data"), dict) else {}
    last_version = last_data.get("schema_version", 1)
    if type(last_version) is not int or last_version != schema_version:
        errors.append("输入与完成事件的审计 schema_version 不一致")
    result_keys = RESULT_KEYS4 if version4 else RESULT_KEYS3 if version3 else RESULT_KEYS2 if version2 else RESULT_KEYS
    if any(key not in bundle for key in result_keys):
        errors.append("缺少最终结果字段")
    if not isinstance(bundle.get("findings"), list) or not isinstance(bundle.get("rejected_findings"), list):
        errors.append("发现和拒绝发现字段必须为数组")
    try:
        result_digest = digest({key: bundle.get(key) for key in result_keys})
        if last_data.get("result_digest") != result_digest:
            errors.append("完成事件与最终结果摘要不一致")
    except (ValueError, TypeError, RecursionError):
        errors.append("最终结果无法规范编码")
    if version4:
        try:
            from .windows_case import verify_case, normalize_windows_finding
            case = bundle.get("windows_case")
            checked = verify_case(case)
            if not checked.get("valid"):
                errors.extend("Windows 材料：" + str(item) for item in checked.get("errors", ["校验未通过"]))
            if not isinstance(case, dict) or bundle.get("evidence") != case.get("evidence"):
                errors.append("运行证据与 Windows 材料映射不一致")
            if isinstance(case, dict) and (first_data.get("case_digest") != case.get("case_digest")
                    or first_data.get("projection_digest") != digest(case.get("model_views"))):
                errors.append("输入清单与 Windows 案例或模型投影不一致")
            if not isinstance(bundle.get("preparation"), dict):
                errors.append("Windows 准备阶段记录无效")
            if checked.get("valid") and isinstance(bundle.get("findings"), list):
                from .windows_investigation_audit import verify_investigation
                errors.extend(verify_investigation(bundle))
                for finding in bundle["findings"]:
                    canonical_finding = normalize_windows_finding(finding, case, validated=True)
                    if any(finding.get(key) != value for key, value in canonical_finding.items()):
                        errors.append("Windows 最终发现不等于宿主指标目录的规范主张")
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
            errors.append("Windows 协作材料结构无效：" + str(exc)[:120])
    return {"valid": not errors, "errors": errors, "event_count": len(events), "note": note}
