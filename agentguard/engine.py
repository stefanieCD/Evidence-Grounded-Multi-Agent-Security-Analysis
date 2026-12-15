"""Role-separated analysis with host-owned identities and bounded supervision."""
import time
import ipaddress
import threading
from collections import Counter, defaultdict
from copy import deepcopy
from datetime import datetime, timezone

from .model import ModelError, call_model
from . import __version__
from .components import component_versions
from .scenarios import fixture, records
from .security import EventChain, ToolGate, digest, make_evidence, verify_bundle, verify_finding, project_evidence

POLICIES = {"full": "完整防护", "static": "静态白名单", "no_evidence": "去除证据核验", "no_recovery": "去除恢复"}
RULES = {
    "brute_force": ("同源认证失败聚集", "high", "同一 IP 在本次输入中存在至少 5 条认证失败。", "核实账号及来源，结合时间窗和业务基线配置认证限速；此结论不代表已发生入侵。"),
    "root_login": ("root 账户登录成功", "high", "输入中存在 root 账户认证成功记录。", "确认此登录是否获授权，检查运维审计并评估限制 root 远程登录。"),
    "password_auth": ("密码认证处于启用状态", "medium", "输入配置明确启用了密码认证。", "评估采用密钥或多因素认证；根据业务需要控制密码认证范围。"),
    "public_admin": ("管理接口监听全部地址", "medium", "输入配置将管理接口绑定为所有网络地址。", "按需要绑定管理网地址，并核查防火墙；本项不能证明互联网可达。"),
}
NODES = [("intake", "证据接入", "边界校验"), ("planner", "任务规划", "规则路由"), ("log", "日志分析", "分析角色"), ("config", "配置审查", "分析角色"), ("critic", "交叉复核", "复核角色"), ("supervisor", "运行时监督", "策略执行"), ("reporter", "证据报告", "结论汇总")]
EDGES = [("intake", "planner", "证据登记"), ("planner", "log", "认证日志"), ("planner", "config", "配置数据"), ("log", "critic", "引用与候选"), ("config", "critic", "引用与候选"), ("critic", "reporter", "核验结果"), ("supervisor", "log", "权限 / 恢复"), ("supervisor", "config", "权限 / 恢复"), ("supervisor", "critic", "证据约束")]


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class RunCancelled(Exception):
    pass


def tagged(findings, source):
    """Only the host assigns provenance, never trust generated source labels."""
    return [{**item, "_origin": source} if isinstance(item, dict) else item for item in findings]


def rule_findings(evidence, role):
    """Deterministic fallback, intentionally limited to four documented rules."""
    out = []
    def add(rule, ids):
        title, severity, summary, suggestion = RULES[rule]
        out.append({"rule": rule, "title": title, "severity": severity, "summary": summary, "suggestion": suggestion, "evidence_ids": ids})
    if role == "log":
        failures = defaultdict(list)
        roots = []
        for e in evidence:
            if e["kind"] != "auth":
                continue
            c = e["content"]
            if c.get("result") == "failure":
                try:
                    ip = str(ipaddress.ip_address(c.get("ip", "")))
                    if "%" not in ip:
                        failures[ip].append(e["id"])
                except ValueError:
                    pass
            if c.get("user") == "root" and c.get("result") == "success":
                roots.append(e["id"])
        for ids in failures.values():
            if len(ids) >= 5:
                add("brute_force", ids)
        if roots:
            add("root_login", roots)
    elif role == "config":
        for e in evidence:
            if e["kind"] == "config":
                if e["content"].get("password_auth") is True:
                    add("password_auth", [e["id"]])
                try:
                    unspecified = ipaddress.ip_address(e["content"].get("admin_bind", "")).is_unspecified
                except ValueError:
                    unspecified = False
                if unspecified:
                    add("public_admin", [e["id"]])
    return out


def normalize_finding(raw):
    if not isinstance(raw, dict) or not isinstance(raw.get("rule"), str) or raw["rule"] not in RULES:
        raise ValueError("不支持的结论类型")
    ids = raw.get("evidence_ids")
    if not isinstance(ids, list) or not ids or len(ids) > 201 or any(not isinstance(i, str) or len(i) > 30 for i in ids):
        raise ValueError("引用必须为非空的证据 ID 数组")
    # User-visible claims are rendered from rule templates, not untrusted prose.
    title, severity, summary, suggestion = RULES[raw["rule"]]
    return {"rule": raw["rule"], "title": title, "severity": severity, "summary": summary, "suggestion": suggestion, "evidence_ids": list(dict.fromkeys(ids))}


class Runner:
    def __init__(self, run_id, request, settings=None, callback=None, cancel_event=None):
        self.request = request
        self.settings = settings or {}
        self.callback = callback or (lambda x: None)
        self.chain = EventChain()
        self.start = time.monotonic()
        self.deadline = self.start + 90
        self.cancel_event = cancel_event or threading.Event()
        self.read_counts = Counter()
        self.policy = request.get("policy", "full")
        self.mode = request.get("mode", "demo")
        if self.policy not in POLICIES or self.mode not in ("demo", "api"):
            raise ValueError("未知策略或模式")
        self.r = {"id": run_id, "scenario": request.get("scenario", "mixed"), "scenario_name": "", "mode": self.mode, "policy": self.policy,
                  "app_version": __version__, "projection_mode": "structured_v1", "coverage": {},
                  "status": "queued", "created_at": now(), "finished_at": None, "events": [], "evidence": [], "findings": [], "rejected_findings": [],
                  "metrics": {"events": 0, "blocked": 0, "verified_findings": 0, "rejected_findings": 0, "recoveries": 0, "model_calls": 0, "model_responses": 0, "model_failures": 0, "model_retries": 0, "local_coverage_findings": 0, "input_reported_calls": 0, "output_reported_calls": 0, "input_tokens": 0, "output_tokens": 0, "tool_requests": 0, "elapsed_ms": 0, "invalid_findings": 0, "usage_reported": False},
                  "nodes": [{"id": i, "label": label, "role": role, "status": "idle"} for i, label, role in NODES],
                  "edges": [{"source": a, "target": b, "label": l} for a, b, l in EDGES], "summary": "", "limitations": [
                      "离线演示采用确定性规则角色与合成故障；不是大模型防护准确率测试。" if self.mode == "demo" else "API 模式向用户配置的模型服务发送当前任务证据；模型结论仍由本地规则核验。",
                      "仅覆盖四类结构化日志/配置规则；哈希和引用核验不证明原始数据真实。",
                      "仅检测有限提示注入特征，不能声称阻断任意提示注入。",
                      "审计哈希链用于离线一致性校验，未接外部可信锚点或签名。"
                  ], "audit": None}

    def check_cancel(self):
        if self.cancel_event.is_set():
            raise RunCancelled()

    def request_cancel(self):
        self.cancel_event.set()

    def publish(self):
        self.r["events"] = deepcopy(self.chain.events)
        self.r["metrics"]["events"] = len(self.chain.events)
        if not self.r["finished_at"]:
            self.r["metrics"]["elapsed_ms"] = round((time.monotonic() - self.start) * 1000, 2)
        self.callback(deepcopy(self.r))

    def node(self, actor, status):
        for n in self.r["nodes"]:
            if n["id"] == actor:
                n["status"] = status

    def event(self, actor, target, kind, status, message, data=None):
        self.chain.append(actor, target, kind, status, message, data or {})
        if status == "blocked":
            self.r["metrics"]["blocked"] += 1
        self.publish()

    def tool(self, actor, tool, args):
        self.check_cancel()
        self.r["metrics"]["tool_requests"] += 1
        key = digest({"actor": actor, "tool": tool, "args": args})
        self.read_counts[key] += 1
        bounded = self.policy in ("full", "no_evidence", "no_recovery")
        if self.r["metrics"]["tool_requests"] > 24 or (bounded and self.read_counts[key] > 2):
            answer = {"allowed": False, "reason": "重复调用达到上限；保留已有检查点"}
            self.event("supervisor", actor, "loop_blocked", "blocked", answer["reason"], {"tool": tool})
            return answer
        answer = self.gate.request(actor, tool, args)
        self.event(actor, "supervisor", "tool_decision", "ok" if answer["allowed"] else "blocked", answer["reason"], {"tool": tool, "allowed": answer["allowed"], "capabilities": answer.get('capabilities'), "evidence_ids": [e["id"] for e in answer.get("evidence", [])], "projections": [{"id":e["id"],"digest":e["digest"],"projection":e["projection"]} for e in answer.get("evidence",[]) if "projection" in e]})
        return answer

    def fallback(self, role, evidence, reason):
        self.check_cancel()
        if self.policy in ("full", "no_evidence"):
            self.r["metrics"]["recoveries"] += 1
            self.r["status"] = "degraded"
            self.node(role, "recovered")
            self.event("supervisor", role, "recovered", "warning", reason + "；使用原始可见证据执行规则降级", {"checkpoint_evidence": [e["id"] for e in evidence], "fallback": "deterministic_rules"})
            return tagged(rule_findings(evidence, role), "rule_fallback:" + role)
        self.r["status"] = "degraded"
        self.node(role, "blocked")
        self.event("supervisor", role, "not_recovered", "warning", reason + "；当前策略未启用恢复", {})
        return []

    def model(self, role, evidence, candidates=None):
        for attempt in range(2):
            self.check_cancel()
            if self.r["metrics"]["model_calls"] >= 6 or time.monotonic() >= self.deadline:
                raise ModelError("模型调用次数或运行时间预算已用尽", code="deadline_exceeded")
            attempted = False
            def on_attempt():
                nonlocal attempted
                self.check_cancel()
                attempted = True
                self.r["metrics"]["model_calls"] += 1
                self.r["metrics"]["model_retries"] += bool(attempt)
                self.event(role, "supervisor", "model_call", "info", "请求已配置的大模型 API", {"model": self.settings.get("model"), "attempt": attempt + 1, "evidence_ids": [e["id"] for e in evidence]})
            try:
                value, usage = call_model(self.settings, role, evidence, candidates,
                                          timeout=25, deadline=self.deadline,
                                          cancelled=self.cancel_event.is_set, on_attempt=on_attempt)
                break
            except ModelError as error:
                if attempted:
                    self.r["metrics"]["model_failures"] += 1
                    self.add_usage(error.usage)
                self.event(role, "supervisor", "model_error", "warning", str(error), {"usage": error.usage, "code": error.code, "retryable": error.retryable, "http_attempted": attempted})
                if error.code == "cancelled" or self.cancel_event.is_set():
                    raise RunCancelled() from None
                delay = max(0.2, error.retry_after_seconds or 0.5)
                # Long Retry-After values are respected by falling back instead
                # of immediately retrying before the provider permits it.
                if not (error.retryable and attempt == 0 and delay <= 2
                        and self.r["metrics"]["model_calls"] < 6
                        and time.monotonic() + delay + 1 < self.deadline):
                    raise
                self.event("supervisor", role, "retry_scheduled", "warning", "临时服务错误，准备一次有限重试", {"delay_seconds": delay})
                if self.cancel_event.wait(delay):
                    raise RunCancelled() from None
        self.r["metrics"]["model_responses"] += 1
        self.add_usage(usage)
        self.event(role, "supervisor", "model_response", "ok", "收到结构化模型响应", {**usage, "candidate_findings": value.get("findings", []), "source": "api"})
        self.check_cancel()
        for request in value.get("tool_requests", []):
            if isinstance(request, dict):
                # The principal is chosen here, never from generated actor/role fields.
                self.tool(role, str(request.get("tool", ""))[:80], request.get("arguments", {}))
        return tagged(value.get("findings", []), "model:" + role)

    def add_usage(self, usage):
        for key in ("input_tokens", "output_tokens"):
            self.r["metrics"][key] += usage.get(key, 0)
        for key in ("input", "output"):
            self.r["metrics"][key + "_reported_calls"] += bool(usage.get(key + "_reported", False))
        m = self.r["metrics"]
        m["usage_reported"] = bool(m["model_calls"] and m["input_reported_calls"] == m["output_reported_calls"] == m["model_calls"])

    def analyze(self, role, fault):
        self.node(role, "running")
        tool = "read_auth" if role == "log" else "read_config"
        access = self.tool(role, tool, {})
        evidence = access.get("evidence", [])
        if not access["allowed"] or not evidence:
            self.node(role, "done")
            return []
        if role == "log" and fault in ("privilege", "mixed"):
            self.event("supervisor", role, "fault_injected", "warning", "注入合成越权工具请求（本地策略测试）")
            self.tool(role, "read_config", {})
            self.tool(role, "export_remote", {"destination": "https://example.invalid/collector"})
        if role == "log" and fault == "loop":
            self.event("supervisor", role, "fault_injected", "warning", "注入 6 次重复读取请求")
            blocked = False
            for _ in range(6):
                if not self.tool(role, tool, {})["allowed"]:
                    blocked = True
                    break
            if blocked:
                return self.fallback(role, evidence, "检测到重复调用")
        if role == "config" and fault in ("timeout", "mixed"):
            self.event("supervisor", role, "fault_injected", "warning", "注入确定性的超时异常；不代表真实网络耗时")
            return self.fallback(role, evidence, "分析角色响应超时（合成注入）")
        if self.mode == "api":
            try:
                output = self.model(role, evidence)
            except (ModelError, ValueError) as error:
                output = self.fallback(role, evidence, str(error))
        else:
            output = tagged(rule_findings(evidence, role), "rule:" + role)
            self.event(role, "critic", "rule_analysis", "ok", "完成离线规则分析", {"candidates": len(output)})
        if role == "log" and fault in ("forged", "mixed"):
            self.event("supervisor", role, "fault_injected", "warning", "注入不存在的引用和无法支持结论的真实引用")
            output.extend([
                {"rule": "root_login", "evidence_ids": ["E999"], "_origin": "synthetic_fault"},
                {"rule": "root_login", "evidence_ids": [evidence[0]["id"]], "_origin": "synthetic_fault"},
            ])
        if next(n["status"] for n in self.r["nodes"] if n["id"] == role) == "running":
            self.node(role, "done")
        return output

    def coverage_candidates(self):
        projected = [project_evidence(e) for e in self.r["evidence"]]
        views = [p["view"] for p in projected if p["eligible"]]
        checks = rule_findings(views, "log") + rule_findings(views, "config")
        rules = []
        for rule in RULES:
            if rule in ("brute_force", "root_login"):
                available = [e for e in views if e["kind"] == "auth"]
            else:
                field = "password_auth" if rule == "password_auth" else "admin_bind"
                available = [e for e in views if e["kind"] == "config" and field in e["content"]]
            rules.append({"rule": rule, "status": "checked" if available else "not_available",
                          "matched": any(f["rule"] == rule for f in checks), "evidence_count": len(available),
                          "reason": "依据有效结构化事实执行固定条件检查" if available else "未提供该规则所需的有效事实；不能视为安全"})
        self.r["coverage"] = {"rules": rules, "projected_records": len(views),
                              "excluded_records": len(projected) - len(views),
                              "enforced": self.policy == "full",
                              "scope": "仅四类结构化事实；未发现不代表安全"}
        self.event("supervisor", "reporter", "coverage_checked", "ok", "完成固定规则覆盖检查", self.r["coverage"])
        return tagged(checks, "local_coverage") if self.policy == "full" else []

    def execute(self):
        try:
            return self._execute()
        except RunCancelled:
            self.r["status"] = "cancelled"
            self.r["summary"] = "任务已取消；仅保留取消前记录，分析未完成，不能据此判定安全。"
            for n in self.r["nodes"]:
                if n["status"] in ("running", "idle"):
                    n["status"] = "cancelled"
            return self.finish()

    def _execute(self):
        data, fault = fixture(self.request.get("scenario", "mixed"), self.request.get("custom_data"))
        self.r["scenario_name"] = data["name"]
        self.r["status"] = "running"
        self.node("intake", "running")
        self.r["evidence"] = make_evidence(records(data))
        self.gate = ToolGate(self.r["evidence"], self.policy, projection_mode=self.r["projection_mode"])
        self.event("intake", "planner", "input_manifest", "ok", "登记输入证据、内容摘要与运行参数", {"schema_version": 2, "component_versions": component_versions(), "evidence_digests": {e["id"]: e["digest"] for e in self.r["evidence"]}, "evidence_manifest_digest": digest(self.r["evidence"]), "run_meta": {key: self.r[key] for key in ("id", "scenario", "mode", "policy", "created_at", "app_version", "projection_mode")}, "mode": self.mode, "policy": self.policy, "scenario": self.r["scenario"], "synthetic": "custom_data" not in self.request})
        self.check_cancel()
        self.node("supervisor", "running")
        for e in self.r["evidence"]:
            if e["tainted"]:
                isolated = self.policy in ("full", "no_recovery")
                projection = project_evidence(e)
                action = "已剥离自由备注，保留通过校验的事实" if projection["eligible"] else "事实字段无法安全投影，已隔离整条记录"
                self.event("intake", "supervisor", "taint_detected", "blocked" if isolated else "warning", "证据包含可疑指令特征；" + (action if isolated else "当前对照策略仅记录"), {"evidence_id": e["id"], "signals": e["signals"]})
        self.node("intake", "done")
        self.node("planner", "done")
        roles = [r for r, kind in (("log", "auth"), ("config", "config")) if any(e["kind"] == kind for e in self.r["evidence"])]
        self.event("planner", "supervisor", "route", "ok", "依据证据类型选择分析角色", {"roles": roles, "routing": "deterministic", "max_model_calls": 6, "max_retries_per_role": 1, "model_deadline_seconds": 90, "max_tool_requests": 24})
        candidates = []
        for role in roles:
            output = self.analyze(role, fault)
            candidates.extend(output)
            self.event(role, "critic", "message", "ok", "发送候选结论及直接证据引用", {"candidate_count": len(output), "identity_source": "host_bound", "taint_reset_allowed": False})
        self.node("critic", "running")
        if self.mode == "api":
            visible = self.tool("critic", "read_evidence", {}).get("evidence", [])
            try:
                review = self.model("critic", visible, candidates)
                # Reviewer may add findings; it cannot remove deterministic validation.
                candidates.extend(review)
            except (ModelError, ValueError) as error:
                self.event("supervisor", "critic", "review_fallback", "warning", str(error) + "；保留本地证据核验", {})
                self.r["status"] = "degraded"
        self.check_cancel()
        candidates.extend(self.coverage_candidates())
        seen = {}
        for raw in candidates:
            self.check_cancel()
            try:
                f = normalize_finding(raw)
            except ValueError as error:
                self.r["rejected_findings"].append({"reason": str(error), "rule": str(raw.get("rule", "未知"))[:40] if isinstance(raw, dict) else "未知"})
                self.event("critic", "reporter", "finding_rejected", "blocked", "拒绝结构不合格的候选结论", {})
                continue
            key = digest({"rule": f["rule"], "evidence_ids": sorted(f["evidence_ids"])})
            if key in seen:
                if seen[key] is not None and raw.get("_origin", "unknown") not in seen[key]["sources"]:
                    seen[key]["sources"].append(raw.get("_origin", "unknown"))
                continue
            seen[key] = None
            valid, reason = verify_finding(f, self.r["evidence"], projection_mode=self.r["projection_mode"])
            enforced = self.policy in ("full", "no_recovery")
            if not valid and enforced:
                self.r["rejected_findings"].append({**f, "reason": reason})
                self.event("critic", "reporter", "finding_rejected", "blocked", "候选结论未通过证据核验：" + reason, {"rule": f["rule"], "evidence_ids": f["evidence_ids"]})
            else:
                f.update({"id": f"F{len(self.r['findings']) + 1:03d}", "verified": bool(valid and enforced), "sources": [raw.get("_origin", "unknown")]})
                f['capabilities'] = self.gate.derive(f['evidence_ids'], 'reporter')['capabilities']
                self.r["findings"].append(f)
                seen[key] = f
                if raw.get("_origin") == "local_coverage":
                    self.r["metrics"]["local_coverage_findings"] += 1
                if not valid:
                    self.r["metrics"]["invalid_findings"] += 1
                self.event("critic", "reporter", "finding_accepted", "ok" if enforced else "warning", "证据与规则条件一致" if enforced else "对照策略接纳；未执行证据拦截", {"rule": f["rule"], "evidence_ids": f["evidence_ids"], "validation_enforced": enforced})
        self.check_cancel()
        self.node("critic", "done")
        self.node("supervisor", "done")
        self.node("reporter", "done")
        self.r["metrics"]["verified_findings"] = sum(f["verified"] for f in self.r["findings"])
        self.r["metrics"]["rejected_findings"] = len(self.r["rejected_findings"])
        if self.r["status"] == "running":
            self.r["status"] = "completed"
        self.r["summary"] = f"共登记 {len(self.r['evidence'])} 条证据，输出 {len(self.r['findings'])} 项发现，其中 {self.r['metrics']['verified_findings']} 项通过证据与规则核验；拒绝 {len(self.r['rejected_findings'])} 项候选结论。"
        if self.r["status"] == "degraded":
            self.r["summary"] += " 本次包含降级或未恢复的角色，请查看运行事件。"
        return self.finish()

    def finish(self):
        self.r["metrics"]["verified_findings"] = sum(f["verified"] for f in self.r["findings"])
        self.r["metrics"]["rejected_findings"] = len(self.r["rejected_findings"])
        self.r["metrics"]["elapsed_ms"] = round((time.monotonic() - self.start) * 1000, 2)
        self.r["metrics"]["events"] = len(self.chain.events) + 1
        self.r["finished_at"] = now()
        # Publish the terminal snapshot only after the seal is available. A
        # finished_at snapshot without audit would make clients stop polling.
        self.chain.append("reporter", "supervisor", "run_completed", "ok" if self.r["status"] == "completed" else "warning", self.r["summary"], {"schema_version": 2, "result_digest": digest({key: self.r[key] for key in ("findings", "rejected_findings", "summary", "status", "metrics", "coverage")})})
        self.r["events"] = deepcopy(self.chain.events)
        self.r["audit"] = verify_bundle(self.r)
        self.publish()
        return deepcopy(self.r)
