"""Local batch analysis: explicit coverage, bounded correlation and sealed evidence.

Drain templates organize records; Sigma produces review candidates. Neither is
treated as model instruction or proof of compromise. This module performs no
network requests, shell commands, or automated response actions.
"""
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import re
import threading
import time

from . import __version__, capabilities
from .components import get_components
from .detection import detect
from .log_mining import mine_logs
from . import windows_events
from .scenarios import validate_custom, records as scenario_records
from .security import EventChain, ZERO_HASH, digest, make_evidence, project_evidence, _valid_timestamp, _valid_ip, _USER_RE

MAX_BYTES, MAX_LINES, MAX_LINE_CHARS = 1024 * 1024, 10000, 4096
SYSLOG = re.compile(r"^(?:<[0-9]{1,3}>)?(?P<timestamp>(?:[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-9]{2})?)|(?:[A-Z][a-z]{2} {1,2}[0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2}))\s+(?P<host>[A-Za-z0-9_.:-]{1,253})\s+(?P<program>[A-Za-z0-9_./-]{1,80})(?:\[[0-9]+\])?:\s?(?P<message>.*)$")
SSH = re.compile(r"^(Failed|Accepted) (password|publickey) for (invalid user )?(\S+) from (\S+) port ([0-9]+)(?:\s.*)?$")
SERVICE_MAP = {"sshd-session": "sshd", "crond": "cron", "crontab": "cron", "clamd": "clamav", "clamdscan": "clamav", "clamscan": "clamav", "systemd": "syslog", "rsyslogd": "syslog"}
PAYLOAD_KEYS = ("artifact_type", "schema_version", "id", "app_version", "status", "created_at", "finished_at", "request", "input_text", "progress", "overview", "templates", "detections", "correlations", "coverage", "records", "provenance", "limitations")
NOTE = "校验输入、行号、结果和事件链的内部一致性；不证明日志来源真实、告警正确或整包未被重新计算替换。可信锚点需独立保存。"


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def validate_request(payload):
    allowed = {"filename", "text", "format", "window_seconds", "threshold"}
    if not isinstance(payload, dict) or set(payload) - allowed:
        raise ValueError("批次输入仅支持 filename、text、format、window_seconds、threshold")
    request = {"filename": "batch.log", "format": "syslog", "window_seconds": 300, "threshold": 5, **payload}
    name, text = request["filename"], request.get("text")
    if not isinstance(name, str) or not name.strip() or len(name) > 120 or any(ord(c) < 32 or ord(c) == 127 for c in name):
        raise ValueError("文件名需为 1—120 个无控制字符的字符")
    if not isinstance(text, str) or not text.strip() or "\x00" in text or "\ufffd" in text:
        raise ValueError("请提供有效非空 UTF-8 日志文本")
    try:
        size = len(text.encode("utf-8"))
    except UnicodeEncodeError:
        raise ValueError("日志文本不能包含无效 Unicode 码点") from None
    if size > MAX_BYTES:
        raise ValueError("每批最多 1 MiB UTF-8 文本")
    lines = text.splitlines()
    limit = 65536 if request["format"] in ("windows_event", "windows_xml") else MAX_LINE_CHARS
    if len(lines) > MAX_LINES or any(len(line) > limit for line in lines):
        raise ValueError(f"每批最多 10000 行，每行最多 {limit} 字符")
    if request["format"] not in ("syslog", "jsonl", "windows_event", "windows_xml"):
        raise ValueError("format 应为 syslog、jsonl、windows_event 或 windows_xml")
    for key, minimum, maximum in (("window_seconds", 1, 86400), ("threshold", 2, 1000)):
        if type(request[key]) is not int or not minimum <= request[key] <= maximum:
            raise ValueError(f"{key} 应为 {minimum}—{maximum} 的整数")
    return request


def _absolute(stamp):
    if not _valid_timestamp(stamp) or not stamp[:4].isdigit():
        return None
    value = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    return value.astimezone(timezone.utc).isoformat() if value.utcoffset() is not None else None


def _auth(fields):
    return (isinstance(fields.get("user"), str) and bool(_USER_RE.fullmatch(fields["user"]))
            and _valid_ip(fields.get("ip")) and fields.get("result") in ("success", "failure"))


def _parse(raw, number, format):
    if format == "windows_event":
        try:
            win = windows_events.normalize(json.loads(raw))
        except (ValueError, RecursionError) as exc:
            raise ValueError("Windows JSON 事件无效：" + str(exc)[:150]) from None
        if win["timestamp"] and not _valid_timestamp(win["timestamp"]):
            raise ValueError("Windows TimeCreated 不是有效 ISO 时间")
        return {"id": f"L{number:06d}", "line": number, "raw": raw, "sha256": _sha(raw),
                **win, "timestamp_iso": _absolute(win["timestamp"])}
    if format == "syslog":
        match = SYSLOG.fullmatch(raw)
        if not match:
            raise ValueError("不符合支持的 syslog 时间、主机与服务头格式")
        data = match.groupdict()
        stamp, host, message = data["timestamp"], data["host"], data["message"]
        if not _valid_timestamp(stamp):
            raise ValueError("syslog 时间字段无效")
        program = data["program"].lower()
        product, service, fields = "linux", SERVICE_MAP.get(program, program), {}
        fields["program"] = program
        match = SSH.fullmatch(message) if service == "sshd" else None
        if match:
            outcome, method, invalid, user, address, port = match.groups()
            if not (outcome == "Accepted" and invalid) and 1 <= int(port) <= 65535:
                candidate = {"user": user, "ip": address, "result": "success" if outcome == "Accepted" else "failure"}
                if _auth(candidate):
                    fields.update(candidate)
                    fields.update({"method": method, "port": int(port)})
    else:
        try:
            data = json.loads(raw)
        except (ValueError, RecursionError):
            raise ValueError("不是有效 JSON 行") from None
        if not isinstance(data, dict) or set(data) - {"product", "service", "timestamp", "host", "fields", "message"}:
            raise ValueError("JSONL 仅支持 product/service/timestamp/host/fields/message")
        product, service = data.get("product"), data.get("service")
        stamp, host, message = data.get("timestamp", ""), data.get("host", ""), data.get("message", "")
        fields = data.get("fields", {})
        if product not in ("linux", "windows") or not isinstance(service, str) or not re.fullmatch(r"[a-z0-9_-]{1,80}", service):
            raise ValueError("JSONL 需显式声明 linux/windows 产品与小写 service")
        if not isinstance(stamp, str) or (stamp and not _valid_timestamp(stamp)):
            raise ValueError("JSONL 时间无效；空值可解析但不能参与关联")
        if not isinstance(host, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,253}", host):
            raise ValueError("JSONL 需显式声明有效 host，不能推定主机相同")
        if not isinstance(message, str) or len(message) > MAX_LINE_CHARS:
            raise ValueError("JSONL message 需为不超过 4096 字符的文本")
        if not isinstance(fields, dict) or len(fields) > 40:
            raise ValueError("JSONL fields 最多 40 个标量字段")
        for key, value in fields.items():
            if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,79}", key):
                raise ValueError("JSONL 字段名无效")
            if value is not None and (type(value) not in (str, int, bool) or (isinstance(value, str) and len(value) > MAX_LINE_CHARS)):
                raise ValueError("JSONL fields 只接受有限文本、整数、布尔或 null")
        if isinstance(fields.get("EventID"), str) and re.fullmatch(r"[0-9]{1,8}", fields["EventID"]):
            fields["EventID"] = int(fields["EventID"])
    kind = "auth" if product == "linux" and service == "sshd" and _auth(fields) else "event"
    if kind == "auth":
        fields["ip"] = str(ipaddress.ip_address(fields["ip"]))
    return {"id": f"L{number:06d}", "line": number, "raw": raw, "sha256": _sha(raw),
            "product": product, "service": service, "host": host, "timestamp": stamp,
            "timestamp_iso": _absolute(stamp), "message": message, "fields": fields, "kind": kind}


def correlate(records, window_seconds, threshold, cancel=None):
    eligible = [r for r in records if r["kind"] == "auth" and r["timestamp_iso"]]
    eligible.sort(key=lambda r: (datetime.fromisoformat(r["timestamp_iso"]), r["line"]))
    by_ip, by_user = defaultdict(list), defaultdict(list)
    for r in eligible:
        by_ip[(r["host"], r["fields"]["ip"])].append(r)
        by_user[(r["host"], r["fields"]["ip"], r["fields"]["user"])].append(r)
    found = []
    omitted = 0

    def emit(rule_id, title, group, members, description):
        nonlocal omitted
        if len(found) >= 500:
            omitted += 1
            return
        found.append({"id": "COR-" + str(len(found) + 1), "rule_id": rule_id, "title": title,
                      "severity": "high" if rule_id == "ag_success_after_failures" else "medium",
                      "source": "agentguard", "description": description, "group": group,
                      "window_seconds": window_seconds, "start": members[0]["timestamp_iso"], "end": members[-1]["timestamp_iso"],
                      "evidence_ids": [r["id"] for r in members], "line_ids": [r["line"] for r in members],
                      "match_count": len(members), "scope": "每主机/来源分组仅报告首个满足条件的闭区间窗口；候选事件需人工核查。"})

    for (host, address), group in sorted(by_ip.items()):
        queue, users, reported = deque(), Counter(), set()
        for r in group:
            if cancel and cancel():
                raise InterruptedError("用户取消关联")
            if r["fields"]["result"] != "failure":
                continue
            current = datetime.fromisoformat(r["timestamp_iso"])
            while queue and (current - datetime.fromisoformat(queue[0]["timestamp_iso"])).total_seconds() > window_seconds:
                old = queue.popleft()
                users[old["fields"]["user"]] -= 1
                if not users[old["fields"]["user"]]:
                    del users[old["fields"]["user"]]
            queue.append(r)
            users[r["fields"]["user"]] += 1
            if len(queue) >= threshold and "burst" not in reported:
                emit("ag_failed_burst", "时间窗内认证失败聚集", {"host": host, "ip": address}, list(queue), f"同主机、同来源在 {window_seconds} 秒内至少 {threshold} 次认证失败。")
                reported.add("burst")
            if len(users) >= threshold and "spray" not in reported:
                emit("ag_password_spray", "多账号认证失败序列", {"host": host, "ip": address}, list(queue), f"同主机、同来源在 {window_seconds} 秒内对至少 {threshold} 个不同账号认证失败。")
                reported.add("spray")
    for (host, address, user), group in sorted(by_user.items()):
        queue = deque()
        for r in group:
            if cancel and cancel():
                raise InterruptedError("用户取消关联")
            current = datetime.fromisoformat(r["timestamp_iso"])
            while queue and (current - datetime.fromisoformat(queue[0]["timestamp_iso"])).total_seconds() > window_seconds:
                queue.popleft()
            if r["fields"]["result"] == "failure":
                queue.append(r)
            elif len(queue) >= threshold:
                emit("ag_success_after_failures", "时间窗内多次失败后认证成功", {"host": host, "ip": address, "user": user}, list(queue) + [r], f"同主机、同来源、同账号在成功前 {window_seconds} 秒内至少 {threshold} 次失败。")
                break
    return found, {"eligible_auth_records": len(eligible), "omitted_correlations": omitted,
                   "window_boundary": "inclusive", "group_limit": "每组每种规则首个窗口；最多 500 项，超额数量单独统计"}


def _attach_caps(findings, records):
    registry = {r["id"]: capabilities.mint(r["id"], r["kind"]) for r in records}
    for finding in findings:
        cap = capabilities.combine(registry[eid] for eid in finding["evidence_ids"])
        if not capabilities.authorize(cap, "reporter"):
            raise ValueError("派生结果无汇报权限")
        finding["capabilities"] = capabilities.public(cap)


class AnalysisRunner:
    def __init__(self, identifier, request, callback=None, cancel_event=None):
        self.request = validate_request(request)
        original_format = self.request["format"]
        xml_provenance = None
        if original_format == "windows_xml":
            normalized, xml_provenance = windows_events.xml_events(self.request["text"])
            self.request = validate_request({**self.request, "text": normalized, "format": "windows_event"})
        self.callback, self.cancel_event = callback, cancel_event or threading.Event()
        self.chain = EventChain()
        self.started = time.monotonic()
        self.r = {"id": identifier, "artifact_type": "batch_analysis", "schema_version": 2,
                  "app_version": __version__, "status": "queued", "created_at": _now(), "finished_at": None,
                  "request": {k: v for k, v in self.request.items() if k != "text"}, "input_text": self.request["text"],
                  "progress": {"stage": "queued", "current": 0, "total": len(self.request["text"].splitlines())},
                  "overview": {}, "templates": [], "detections": [], "correlations": [], "records": [],
                  "coverage": {"rules": [], "unparsed_line_ids": [], "no_absolute_time_line_ids": []}, "events": [],
                  "provenance": {"input_sha256": _sha(self.request["text"]), "components": get_components()["components"]},
                  "audit": {"valid": False, "errors": ["尚未封存"], "event_count": 0, "note": NOTE},
                  "entities": {"processes": [], "edges": [], "omitted_processes": 0, "omitted_edges": 0},
                  "limitations": ["模板是文本归类，不构成威胁判断；规则命中是核查线索，不等于入侵。",
                                  "仅执行固定 Sigma 子集与本地时序规则，不提供完整 SIEM 覆盖；Windows 时间精确到微秒。",
                                  "缺少年份或时区的时间不进入时间窗关联；服务映射与字段标准化由本项目适配器完成。",
                                  "日志保存在本机；导出包含原始文本，模板掩码不等于匿名化。",
                                  "CaMeL 仅复用来源与读者传播原语，不包含论文完整解释器或安全保证。"]}
        if xml_provenance:
            self.r["request"]["format"] = original_format
            self.r["provenance"]["import_adapter"] = xml_provenance

    def request_cancel(self):
        self.cancel_event.set()

    def _check(self):
        if self.cancel_event.is_set():
            raise InterruptedError("用户取消")

    def _publish(self):
        self.r["events"] = list(self.chain.events)
        if self.callback:
            self.callback(self.r)

    def _stage(self, stage, current):
        self.r["progress"].update({"stage": stage, "current": current})
        self.chain.append("host", stage, "analysis_stage", "ok", stage, {"processed": current})
        self._publish()
        self._check()

    def execute(self):
        self.r["status"] = "running"
        self.chain.append("host", "analysis", "analysis_input", "ok", "登记批次输入与组件来源", {"input_sha256": self.r["provenance"]["input_sha256"], "components_digest": digest(self.r["provenance"]["components"])})
        lines = self.request["text"].splitlines()
        blank, unsupported, processed = [], [], 0
        try:
            self._stage("parse", 0)
            for number, raw in enumerate(lines, 1):
                self._check()
                if not raw.strip():
                    blank.append(number)
                else:
                    try:
                        self.r["records"].append(_parse(raw, number, self.request["format"]))
                    except ValueError as exc:
                        unsupported.append({"line": number, "reason": str(exc)})
                processed = number
            self.r["coverage"].update({"unparsed_line_ids": [v["line"] for v in unsupported], "unparsed": unsupported,
                                       "no_absolute_time_line_ids": [r["line"] for r in self.r["records"] if not r["timestamp_iso"]],
                                       "blank_line_ids": blank, "service_mapping": SERVICE_MAP,
                                       "scope": "未解析、缺时间、字段未知均单独列示，不按安全或未命中统计。"})
            self._stage("templates", processed)
            # Use parsed message text, preserving the original 1-based line map.
            # JSONL descriptions may legally contain escaped CR/LF. Flatten only
            # the mining view; matching, raw evidence and audit retain originals.
            messages = {r["line"]: (r["message"] or r["raw"]).replace("\r", " ").replace("\n", " ") for r in self.r["records"]}
            mining_lines = [messages.get(i, line) for i, line in enumerate(lines, 1)]
            shortened = [i for i, line in enumerate(mining_lines, 1) if len(line) > MAX_LINE_CHARS]
            mined = mine_logs([line[:MAX_LINE_CHARS] for line in mining_lines], cancel=self.cancel_event.is_set)
            self.r["templates"] = mined["clusters"]
            self.r["coverage"]["mining"] = {k: v for k, v in mined.items() if k not in ("clusters", "component")}
            self.r["coverage"]["mining"]["message_projection"] = "解析消息用于聚类，消息内 CR/LF 转为空格；原始行与检测消息不变。"
            self.r["coverage"]["mining"]["shortened_view_line_ids"] = shortened
            self._stage("sigma", processed)
            self.r["detections"], self.r["coverage"]["rules"] = detect(self.r["records"], self.cancel_event.is_set)
            self._stage("correlation", processed)
            self.r["correlations"], correlation = correlate(self.r["records"], self.request["window_seconds"], self.request["threshold"], self.cancel_event.is_set)
            windows_correlations, windows_coverage = windows_events.correlate(self.r["records"], self.request["window_seconds"], self.request["threshold"])
            self.r["correlations"].extend(windows_correlations)
            correlation["windows"] = windows_coverage
            self.r["entities"] = windows_events.entities(self.r["records"])
            self.r["coverage"]["correlation"] = correlation
            _attach_caps(self.r["detections"] + self.r["correlations"], self.r["records"])
            self._check()
            status = "completed"
        except InterruptedError:
            status = "cancelled"
            self.r["limitations"].append("用户取消；仅保留已完成阶段，空结果不代表检测已执行。")
        except Exception as exc:
            status = "failed"
            self.r["limitations"].append("分析未能完成（" + type(exc).__name__ + "）；结果仅覆盖已完成阶段，请核查输入格式。")
        # Seal terminal state atomically: callbacks never observe finished data
        # with a missing final event or an uncomputed audit.
        self.r["overview"] = {"total_lines": len(lines), "processed_lines": processed, "blank_lines": len(blank),
                              "parsed_records": len(self.r["records"]), "unsupported_records": len(unsupported),
                              "template_count": len(self.r["templates"]), "matched_rules": len(self.r["detections"]),
                              "detection_count": sum(v["match_count"] for v in self.r["detections"]),
                              "correlation_count": len(self.r["correlations"]), "elapsed_ms": round((time.monotonic() - self.started) * 1000, 2)}
        # Cancellation during matching can leave completed detections without
        # capability labels. Attach from host records before sealing partials.
        _attach_caps(self.r["detections"] + self.r["correlations"], self.r["records"])
        self.r["coverage"]["unprocessed_line_ids"] = list(range(processed + 1, len(lines) + 1))
        self.r["coverage"].update({"unparsed_line_ids": [v["line"] for v in unsupported], "unparsed": unsupported, "blank_line_ids": blank})
        self.r["status"], self.r["finished_at"] = status, _now()
        self.r["progress"].update({"stage": status, "current": processed})
        self.chain.append("host", "audit", "analysis_finished", status, "封存批次分析", {"result_digest": digest(_payload(self.r))})
        self.r["events"] = list(self.chain.events)
        self.r["audit"] = verify_analysis(self.r)
        self._publish()
        return self.r


def _payload(bundle):
    keys = PAYLOAD_KEYS + (("entities",) if bundle.get("schema_version") == 2 else ())
    return {k: bundle[k] for k in keys}


def verify_analysis(bundle):
    errors = []
    events = bundle.get("events", []) if isinstance(bundle, dict) else []
    try:
        if bundle["artifact_type"] != "batch_analysis" or bundle["schema_version"] not in (1, 2):
            raise ValueError("不支持的批次审计格式")
        if bundle["status"] not in ("completed", "cancelled", "failed") or not bundle["finished_at"]:
            errors.append("分析尚未完成封存")
        if not isinstance(events, list) or len(events) < 2:
            raise ValueError("缺少批次输入与封存事件")
        previous = ZERO_HASH
        for index, event in enumerate(events, 1):
            if event["seq"] != index or event["prev_hash"] != previous or event["hash"] != digest({k: v for k, v in event.items() if k != "hash"}):
                errors.append(f"事件 {index} 哈希链不一致")
            previous = event["hash"]
        input_hash = _sha(bundle["input_text"])
        if input_hash != bundle["provenance"]["input_sha256"] or events[0]["kind"] != "analysis_input" or events[0]["data"] != {"input_sha256": input_hash, "components_digest": digest(bundle["provenance"]["components"])}:
            errors.append("输入或组件清单摘要不一致")
        if events[-1]["kind"] != "analysis_finished" or events[-1]["data"].get("result_digest") != digest(_payload(bundle)):
            errors.append("最终结果摘要不一致")
        parse_format = bundle["request"]["format"]
        if parse_format == "windows_xml":
            original = bundle["provenance"]["import_adapter"]["original_text"]
            normalized, expected_adapter = windows_events.xml_events(original)
            if normalized != bundle["input_text"] or expected_adapter != bundle["provenance"]["import_adapter"]:
                errors.append("Windows XML 原始来源与规范化视图不一致")
            parse_format = "windows_event"
        lines, known = bundle["input_text"].splitlines(), {}
        for record in bundle["records"]:
            number, identifier = record["line"], record["id"]
            if type(number) is not int or not 1 <= number <= len(lines) or identifier != f"L{number:06d}" or identifier in known:
                raise ValueError("证据行号或标识无效")
            if lines[number - 1] != record["raw"] or _sha(record["raw"]) != record["sha256"]:
                errors.append(identifier + " 原始行不一致")
            # Reproject fields so a resealed but internally altered typed record
            # cannot claim that arbitrary JSON authority came from a log line.
            if record != _parse(record["raw"], number, parse_format):
                errors.append(identifier + " 结构化字段不对应原始文本")
            known[identifier] = record
        for finding in bundle["detections"] + bundle["correlations"]:
            ids = finding["evidence_ids"]
            if not ids or len(ids) != len(set(ids)) or any(i not in known for i in ids):
                raise ValueError("检测结果引用无效证据")
            if finding["line_ids"] != [known[i]["line"] for i in ids] or finding["match_count"] != len(ids):
                errors.append("检测结果计数或行号不一致")
            expected = capabilities.public(capabilities.combine(capabilities.mint(i, known[i]["kind"]) for i in ids))
            if finding.get("capabilities") != expected:
                errors.append("检测结果的来源/读者传播不一致")
    except (KeyError, TypeError, ValueError, AttributeError, IndexError, RecursionError, OverflowError) as exc:
        errors.append("审计包结构无效：" + str(exc)[:160])
    return {"valid": not errors, "errors": errors, "event_count": len(events) if isinstance(events, list) else 0, "note": NOTE}


def handoff(bundle, evidence_ids):
    if bundle.get("status") != "completed" or not verify_analysis(bundle)["valid"]:
        raise ValueError("仅可复核已完成且审计有效的批次")
    if (not isinstance(evidence_ids, list) or not 1 <= len(evidence_ids) <= 200
            or any(not isinstance(i, str) for i in evidence_ids) or len(set(evidence_ids)) != len(evidence_ids)):
        raise ValueError("请选择 1—200 个不同的证据标识")
    known, logs = {r["id"]: r for r in bundle["records"]}, []
    for identifier in evidence_ids:
        r = known.get(identifier)
        if not r or r["kind"] != "auth" or not _valid_timestamp(r["timestamp"]):
            raise ValueError(identifier + " 不是可复核的有效认证记录；Windows/通用事件仍在日志研判页核查")
        logs.append({"timestamp": r["timestamp"], **{k: r["fields"][k] for k in ("user", "ip", "result")},
                     "note": f"batch={bundle['id']}; evidence={identifier}; line={r['line']}; input_sha256={bundle['provenance']['input_sha256']}; line_sha256={r['sha256']}"})
    data = validate_custom({"name": ("批次复核 · " + bundle["request"]["filename"])[:80], "auth_logs": logs, "config": {}})
    if any(not project_evidence(e)["eligible"] for e in make_evidence(scenario_records(data))):
        raise ValueError("所选记录未通过原有工作台的事实投影")
    return {"custom_data": data, "selected_ids": evidence_ids,
            "limitations": ["只传递所选认证事实与来源摘要；本操作不调用模型。",
                            "原工作台的失败聚集按所选批次计数；时间窗结论以日志研判页为准。",
                            "配置与 Windows/通用事件未传递；最多选择 200 条。"]}
