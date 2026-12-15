"""Bounded recursive-improvement ledger for sealed analysis artifacts.

This deliberately does not modify rules, prompts, models, or host settings.
It turns coverage gaps in verified snapshots into human-reviewed improvement
backlog items.  That is the safe outer loop: observe -> propose -> replay ->
approve or reject -> retain the decision and its provenance.
"""
from copy import deepcopy
from datetime import datetime, timezone
import re
import threading
import uuid

from .security import EventChain, ZERO_HASH, digest

SCHEMA_VERSION = 1
MAX_CANDIDATES = 100
_ID = re.compile(r"[a-f0-9]{16}\Z")
_CANDIDATE = re.compile(r"EV-[a-f0-9]{12}\Z")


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


class EvolutionManager:
    """A local, append-only decision journal around non-mutating proposals."""

    def __init__(self, app, writer):
        self.app, self.write = app, writer
        self.path = app.data_dir / "evolution.json"
        self.lock = threading.RLock()
        self.value = {"schema_version": SCHEMA_VERSION, "created_at": _now(),
                      "candidates": [], "events": []}
        if self.path.exists():
            try:
                import json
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
        for item in candidates:
            if not isinstance(item, dict) or set(item) != {
                "id", "kind", "status", "created_at", "updated_at", "source", "proposal", "decision"
            }:
                return False
            if (not isinstance(item["id"], str) or not _CANDIDATE.fullmatch(item["id"]) or item["id"] in seen
                    or item["kind"] not in ("parser_coverage", "time_coverage", "correlation_coverage")
                    or item["status"] not in ("proposed", "accepted", "rejected")
                    or not isinstance(item["source"], dict) or not isinstance(item["proposal"], dict)
                    or item["decision"] is not None and not isinstance(item["decision"], dict)):
                return False
            seen.add(item["id"])
        return True

    def _save(self):
        self.write(self.path, self.value)

    def _append(self, kind, message, data):
        chain = EventChain()
        chain.events = deepcopy(self.value["events"])
        chain.append("evolution_guard", "improvement_backlog", kind, "ok", message, data)
        self.value["events"] = chain.events

    def status(self):
        with self.lock:
            candidates = deepcopy(self.value["candidates"])
            counts = {state: sum(item["status"] == state for item in candidates)
                      for state in ("proposed", "accepted", "rejected")}
            return {
                "schema_version": SCHEMA_VERSION,
                "mode": "bounded_rsi_v1",
                "candidates": candidates,
                "counts": counts,
                "event_count": len(self.value["events"]),
                "chain_valid": _valid_events(self.value["events"]),
                "guardrails": [
                    "候选仅是改进待办，不会自动改写检测规则、提示词、模型、权限或系统配置。",
                    "只从已封存且通过内部校验的结果提取覆盖缺口；不读取新的外部材料。",
                    "接受候选不等于上线。实现改动必须在冻结回放集上复测，并由人工另行发布。",
                    "每次提出、接受或拒绝均写入本地哈希链；这证明账本内部一致性，不证明来源真实性。",
                ],
                "recovery_notice": self.value.get("recovery_notice"),
            }

    def _sources(self):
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
        traffic = self.app.traffic.list().get("analyses", [])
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

    def propose(self):
        """Create at most one open candidate per sealed artifact and kind."""
        with self.lock:
            if self.value.get("recovery_notice"):
                raise ValueError(self.value["recovery_notice"])
            existing = {(item["kind"], item["source"].get("artifact_type"), item["source"].get("id"))
                        for item in self.value["candidates"]}
            created = []
            for kind, source, proposal in self._sources():
                key = (kind, source["artifact_type"], source["id"])
                if key in existing or len(self.value["candidates"]) >= MAX_CANDIDATES:
                    continue
                candidate = {
                    "id": "EV-" + uuid.uuid4().hex[:12],
                    "kind": kind, "status": "proposed", "created_at": _now(), "updated_at": _now(),
                    "source": source, "proposal": proposal, "decision": None,
                }
                self.value["candidates"].append(candidate)
                self._append("proposal_created", "从已封存结果提出覆盖改进候选",
                             {"candidate_id": candidate["id"], "kind": kind, "source": source})
                created.append(deepcopy(candidate))
            if created:
                self._save()
            return {"created": created, "status": self.status()}

    def decide(self, candidate_id, decision, note=""):
        if not isinstance(candidate_id, str) or not _CANDIDATE.fullmatch(candidate_id):
            raise ValueError("候选标识无效")
        if decision not in ("accepted", "rejected") or not isinstance(note, str) or len(note) > 500:
            raise ValueError("决策或说明无效")
        with self.lock:
            for item in self.value["candidates"]:
                if item["id"] != candidate_id:
                    continue
                if item["status"] != "proposed":
                    raise ValueError("该候选已经决策，不能改写历史")
                item["status"], item["updated_at"] = decision, _now()
                item["decision"] = {"decision": decision, "note": note.strip(), "decided_at": item["updated_at"]}
                self._append("proposal_decided", "人工决定改进候选",
                             {"candidate_id": candidate_id, "decision": decision, "note": note.strip()})
                self._save()
                return self.status()
        raise ValueError("改进候选不存在")
