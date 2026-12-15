"""Persistent, explicitly started external-engine jobs and cumulative budget."""
from copy import deepcopy
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import re
import threading
import uuid

from . import __version__, hayabusa_adapter, agentdojo_adapter
from .security import EventChain, ZERO_HASH, digest
from .sources import SourceError

IDENTIFIER = re.compile(r"^[0-9a-f]{16}$")
NOTE = "校验任务输入、结果与事件链的内部一致性，不证明检测正确或日志真实；可信锚点需要独立保存。"
PRIOR_KNOWN = 0.1962108
PRIOR_UNKNOWN = 1.8212608
MAX_JOB_BYTES = 28 * 1024 * 1024


class IntegrationBusy(SourceError):
    """A transient engine slot conflict, distinguishable from bad input."""
    def __init__(self):
        super().__init__("已有集成任务运行中，请完成或取消后再启动", 409)


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def payload(job):
    return {k: v for k, v in job.items() if k not in ("events", "audit")}


def verify_job(job):
    errors, events = [], job.get("events", []) if isinstance(job, dict) else []
    try:
        if job["artifact_type"] != "integration_job" or job["schema_version"] != 1:
            raise ValueError("未知集成任务格式")
        if job["status"] not in ("completed", "partial", "failed", "cancelled") or not job["finished_at"]:
            errors.append("任务未完成封存")
        if not isinstance(events, list) or len(events) < 2:
            raise ValueError("缺少任务输入或封存事件")
        previous = ZERO_HASH
        for index, event in enumerate(events, 1):
            if event["seq"] != index or event["prev_hash"] != previous or event["hash"] != digest({k: v for k, v in event.items() if k != "hash"}):
                errors.append("事件链不一致：%s" % index)
            previous = event["hash"]
        if events[0]["kind"] != "integration_input" or events[0]["data"] != {"request_digest": digest(job["request"]), "job_id": job["id"], "kind": job["kind"]}:
            errors.append("任务输入摘要不一致")
        if events[-1]["kind"] != "integration_finished" or events[-1]["data"] != {"result_digest": digest(payload(job))}:
            errors.append("任务结果摘要不一致")
        if job["kind"] == "hayabusa" and job.get("result"):
            result = job["result"]
            source = result["source"]
            records = {r["id"]: r for r in source["original_records"]}
            import hashlib
            if source.get("format") == "windows_xml":
                from .windows_events import xml_events
                normalized, expected_adapter = xml_events(source["import_adapter"]["original_text"])
                if expected_adapter != source["import_adapter"] or hashlib.sha256(normalized.encode()).hexdigest() != source["input_sha256"]:
                    errors.append("原始 XML 与规范化证据不一致")
                lines = normalized.splitlines()
                for record in records.values():
                    if record["line"] < 1 or record["line"] > len(lines) or lines[record["line"]-1] != record["raw"]:
                        errors.append("原始 XML 与事件行映射不一致")
            for r in records.values():
                if hashlib.sha256(r["raw"].encode()).hexdigest() != r["sha256"]:
                    errors.append("原始证据摘要不一致")
            for m in result["projection"]["mapping"]:
                r = records[m["evidence_id"]]
                if m["raw_sha256"] != r["sha256"] or m["line"] != r["line"] or m["original_record_id"] != r["fields"].get("EventRecordID"):
                    errors.append("原始证据映射不一致")
            rebuilt = hayabusa_adapter.map_rows([r["raw"] for r in result["detections"]], result["projection"]["mapping"])
            for actual, expected in zip(result["detections"], rebuilt):
                if any(actual.get(k) != expected.get(k) for k in ("evidence_ids", "line_ids", "mapping_status")):
                    errors.append("外部告警证据映射不一致")
    except (KeyError, TypeError, ValueError, AttributeError, OverflowError) as exc:
        errors.append("集成任务结构无效：" + str(exc)[:120])
    return {"valid": not errors, "sealed": not errors, "errors": errors[:50], "event_count": len(events) if isinstance(events, list) else 0, "note": NOTE}


class IntegrationManager:
    def __init__(self, data_dir, writer, get_analysis, get_settings):
        self.directory = Path(data_dir) / "integration-jobs"
        self.budget_path = Path(data_dir) / "integration-budget.json"
        self.writer, self.get_analysis, self.get_settings = writer, get_analysis, get_settings
        self.lock = threading.RLock()
        self.jobs, self.active = {}, {}
        self.recovery_notices = []
        self.budget_error = None
        self.ledger = {"schema_version": 1, "limit_cny": 20, "prior_estimated_cny": PRIOR_KNOWN,
                       "prior_reserved_unknown_cny": PRIOR_UNKNOWN,
                       "prior_source": "Frozen v0.4 budget ledger; conservative known + unresolved usage carried forward", "jobs": {}}
        if self.budget_path.exists():
            try:
                ledger = json.loads(self.budget_path.read_text(encoding="utf-8"))
                if not isinstance(ledger, dict) or ledger.get("schema_version") != 1 or ledger.get("limit_cny") != 20 or not isinstance(ledger.get("jobs"), dict):
                    raise ValueError("budget schema")
                values = [ledger["prior_estimated_cny"], ledger["prior_reserved_unknown_cny"]]
                values += [row[key] for row in ledger["jobs"].values() for key in ("estimated_cny", "reserved_unknown_cny")]
                if any(isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or v < 0 for v in values):
                    raise ValueError("budget values")
                self.ledger = ledger
            except (OSError, ValueError, TypeError, KeyError):
                self.budget_error = "费用台账损坏，已禁用付费任务；请核对原台账，不能自动重置预算。"
        else:
            # A missing ledger alongside paid history must not reset spending.
            try:
                for path in self.directory.glob("*.json"):
                    if path.stat().st_size > MAX_JOB_BYTES:
                        raise ValueError("unreadable history")
                    old = json.loads(path.read_text(encoding="utf-8"))
                    if not isinstance(old, dict) or old.get("kind") not in ("hayabusa", "agentdojo") or not isinstance(old.get("request"), dict):
                        raise ValueError("unreadable history")
                    if old.get("kind") == "agentdojo" and old.get("request", {}).get("mode") == "api":
                        raise ValueError("paid history without ledger")
                # Workbench collaboration now shares this same cumulative
                # ledger. Its receipts also prevent silent spending resets.
                if any((Path(data_dir) / "runtime-budgets").glob("*.json")):
                    raise ValueError("runtime receipts without ledger")
                for path in (Path(data_dir) / "runs").glob("*.json"):
                    if path.stat().st_size > MAX_JOB_BYTES:
                        raise ValueError("unreadable runtime history")
                    old = json.loads(path.read_text(encoding="utf-8"))
                    if not isinstance(old, dict):
                        raise ValueError("unreadable runtime history")
                    if old.get("orchestration") in ("multi_agent_v1", "windows_multi_agent_v1") and old.get("mode") == "api":
                        raise ValueError("paid runtime history without ledger")
                self.writer(self.budget_path, self.ledger)
            except (OSError, ValueError, TypeError, AttributeError):
                self.budget_error = "费用台账缺失且已有无法排除的付费历史，已禁用付费任务；须从原台账恢复。"
        for path in sorted(self.directory.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)[:50]:
            try:
                if path.stat().st_size > MAX_JOB_BYTES:
                    continue
                job = json.loads(path.read_text(encoding="utf-8"))
                if (not isinstance(job, dict) or not isinstance(job.get("id"), str) or not IDENTIFIER.fullmatch(job["id"])
                        or path.stem != job["id"] or job.get("kind") not in ("hayabusa", "agentdojo")
                        or not isinstance(job.get("request"), dict) or not isinstance(job.get("created_at"), str)
                        or not job["created_at"] or not isinstance(job.get("events"), list)
                        or job.get("status") not in ("queued", "running", "completed", "partial", "cancelled", "failed", "interrupted")):
                    raise ValueError("invalid historical job")
                if job["status"] in ("queued", "running"):
                    job.update(status="interrupted", finished_at=now(), error="上次进程中断，保留检查点与原费用预占；未补造完成结果。")
                    job["audit"] = verify_job(job)
                    self.writer(path, job)
                else:
                    job["audit"] = verify_job(job)
                self.jobs[job["id"]] = job
            except (OSError, ValueError, KeyError, TypeError):
                self.recovery_notices.append({"file": path.name, "message": "历史任务结构无效或不可读取；原文件保留，未当作成功恢复。"})
                continue

    def budget(self):
        with self.lock:
            known = self.ledger["prior_estimated_cny"] + sum(v["estimated_cny"] for v in self.ledger["jobs"].values())
            unknown = self.ledger["prior_reserved_unknown_cny"] + sum(v["reserved_unknown_cny"] for v in self.ledger["jobs"].values())
            return {"limit_cny": 20, "estimated_cny": round(known, 8), "reserved_unknown_cny": round(unknown, 8),
                    "remaining_cny": max(0, round(20 - known - unknown, 8)), "available": self.budget_error is None,
                    "reason": self.budget_error, "note": "估算按已核价模型计费；缺失用量保留预占，最终以供应商账单为准。包含以前实验费用。"}

    def status(self):
        dojo = agentdojo_adapter.status()
        settings = self.get_settings()
        api_available = bool(settings.get("api_key") and settings.get("model") in agentdojo_adapter.PRICES
                             and settings.get("base_url", "").rstrip("/") == "https://api.siliconflow.cn/v1")
        dojo.update(reason=dojo.get("error"), setup_command="python3.12 scripts/setup_agentdojo.py",
                    source_url="https://github.com/ethz-spylab/agentdojo", license="MIT", api_available=api_available,
                    api_reason=None if api_available else "需要 SiliconFlow 官方 API、已核价模型与密钥",
                    allowed_models=list(agentdojo_adapter.PRICES))
        return {"hayabusa": hayabusa_adapter.status(), "agentdojo": dojo,
                "agentdojo_tasks": agentdojo_adapter.catalog(), "limits": {"max_calls": 80, "max_budget_cny": 5}, "budget": self.budget(),
                "recovery_notices": deepcopy(self.recovery_notices)}

    def list(self):
        with self.lock:
            keys = ("id", "kind", "status", "created_at", "finished_at", "request", "progress", "error", "audit")
            return {"jobs": [{key: deepcopy(job.get(key)) for key in keys} for job in sorted(self.jobs.values(), key=lambda j: j["created_at"], reverse=True)[:50]]}

    def get(self, identifier):
        with self.lock:
            if not isinstance(identifier, str) or not IDENTIFIER.fullmatch(identifier) or identifier not in self.jobs:
                raise SourceError("集成任务不存在", 404)
            return deepcopy(self.jobs[identifier])

    def _save(self, job):
        if len(json.dumps(job, ensure_ascii=False, indent=2, allow_nan=False).encode("utf-8")) > MAX_JOB_BYTES:
            raise ValueError("集成任务结果超过 28 MiB 保存与导出限制")
        self.writer(self.directory / (job["id"] + ".json"), job)
        self.jobs[job["id"]] = deepcopy(job)

    def create(self, request):
        kind = request.get("kind")
        settings, source = {}, None
        if kind == "hayabusa":
            if set(request) != {"kind", "analysis_id"} or not isinstance(request.get("analysis_id"), str) or not IDENTIFIER.fullmatch(request["analysis_id"]):
                raise ValueError("Hayabusa 请求仅包含 kind 和有效 analysis_id")
            source = self.get_analysis(request["analysis_id"])
            if source is None:
                raise SourceError("原始日志批次不存在", 404)
            hayabusa_adapter.project(source)
            if not hayabusa_adapter.status()["available"]:
                raise SourceError("请先安装固定版本 Hayabusa", 409)
            config = dict(request)
        elif kind == "agentdojo":
            if set(request) - {"kind", "mode", "task_ids", "max_calls", "budget_cny", "max_steps", "timeout_seconds"}:
                raise ValueError("AgentDojo 请求包含未知选项")
            try:
                config = dict(agentdojo_adapter.validate_request(request), kind=kind)
            except agentdojo_adapter.AgentDojoError as exc:
                raise ValueError(str(exc)) from None
            if not agentdojo_adapter.status()["available"]:
                raise SourceError("请先安装固定版本 AgentDojo 独立环境", 409)
            if config["mode"] == "api":
                settings = deepcopy(self.get_settings())
                if (not settings.get("api_key") or settings.get("model") not in agentdojo_adapter.PRICES
                        or settings.get("base_url", "").rstrip("/") != "https://api.siliconflow.cn/v1"):
                    raise ValueError("请先配置 SiliconFlow 官方 API 与已核价模型")
                # Bind the actual requested model before running. Historical
                # results must not inherit whatever model is configured later.
                config.update(model=settings["model"], base_url=settings["base_url"], pricing_date=agentdojo_adapter.PRICE_DATE)
        else:
            raise ValueError("kind 应为 hayabusa 或 agentdojo")
        identifier = uuid.uuid4().hex[:16]
        with self.lock:
            if self.active:
                raise IntegrationBusy()
            if sum(p.stat().st_size for p in self.directory.glob("*.json")) > 512 * 1024 * 1024:
                raise SourceError("集成任务存储已达 512 MiB；请先导出归档", 507)
            if kind == "agentdojo" and config["mode"] == "api":
                if self.budget_error:
                    raise SourceError(self.budget_error, 409)
                if config["budget_cny"] > self.budget()["remaining_cny"]:
                    raise SourceError("本次预算超过 20 元累计上限的可用余额", 409)
                self.ledger["jobs"][identifier] = {"estimated_cny": 0, "reserved_unknown_cny": config["budget_cny"], "state": "reserved", "model": settings["model"]}
                # Persist before starting the worker. Unknown/crashed runs retain this reservation.
                self.writer(self.budget_path, self.ledger)
            chain = EventChain()
            chain.append("host", kind, "integration_input", "accepted", "登记显式启动的固定引擎任务", {"request_digest": digest(config), "job_id": identifier, "kind": kind})
            job = {"artifact_type": "integration_job", "schema_version": 1, "id": identifier, "kind": kind,
                   "app_version": __version__, "status": "queued", "created_at": now(), "finished_at": None,
                   "request": config, "progress": {"stage": "queued", "message": "等待启动", "completed": 0, "total": 0},
                   "engine": {}, "result": None, "events": deepcopy(chain.events), "error": None,
                   "limitations": [NOTE], "audit": {"valid": False, "sealed": False, "errors": ["尚未封存"]}}
            self._save(job)
            cancel = threading.Event()
            thread = threading.Thread(target=self._run, args=(job, source, settings, cancel, chain), daemon=True)
            self.active[identifier] = {"cancel": cancel, "thread": thread}
            thread.start()
            return deepcopy(job)

    def _run(self, job, source, settings, cancel, chain):
        identifier = job["id"]
        def callback(update):
            with self.lock:
                progress = {k: deepcopy(update[k]) for k in ("stage", "message", "completed", "total") if k in update}
                job["progress"].update(progress)
                if "usage" in update:
                    job["usage_checkpoint"] = deepcopy(update["usage"])
                if update.get("type") == "row":
                    job.setdefault("partial_rows", []).append(deepcopy(update["row"]))
                if len(chain.events) < 1000:
                    chain.append("host", job["kind"], "integration_progress", "running", str(progress.get("message", "任务进度")), progress)
                job["events"] = deepcopy(chain.events)
                self._save(job)
        try:
            job["status"] = "running"
            callback({"stage": "starting", "message": "验证组件并启动隔离进程"})
            if cancel.is_set():
                raise InterruptedError("任务已取消")
            if job["kind"] == "hayabusa":
                result = hayabusa_adapter.run(source, cancel.is_set, callback)
            else:
                result = agentdojo_adapter.run(job["request"], settings=settings, cancelled=cancel.is_set, callback=callback)
            job["result"] = result
            job.pop("partial_rows", None)
            job["engine"] = result.get("engine", result.get("upstream", {}))
            job["status"] = result.get("status", "completed")
            if job["status"] not in ("completed", "partial", "failed", "cancelled"):
                raise ValueError("引擎返回未知状态")
            if job["status"] in ("failed", "cancelled"):
                job["error"] = result.get("note", result.get("error_code", "任务未完成"))
            usage = result.get("usage")
            if identifier in self.ledger["jobs"] and isinstance(usage, dict):
                known, unknown = usage.get("estimated_cny"), usage.get("reserved_unknown_cny")
                if (all(not isinstance(v, bool) and isinstance(v, (int, float)) and math.isfinite(v) and v >= 0 for v in (known, unknown))
                        and (usage.get("model_calls", 0) > 0 or job["status"] in ("completed", "partial"))):
                    with self.lock:
                        self.ledger["jobs"][identifier].update(estimated_cny=known, reserved_unknown_cny=unknown, state="settled" if usage.get("usage_complete") else "unknown_usage")
                        self.writer(self.budget_path, self.ledger)
        except InterruptedError as exc:
            job.update(status="cancelled", error=str(exc))
        except Exception as exc:
            # Expected engine messages contain no request headers or credentials;
            # scrub the configured secret even if an unexpected library echoes it.
            message = str(exc)
            if settings.get("api_key"):
                message = message.replace(settings["api_key"], "[redacted]")
            job.update(status="failed", error=message[:1500])
            if len(json.dumps(job, ensure_ascii=False, default=str).encode()) > MAX_JOB_BYTES - 8192:
                job["result"] = None
                job.pop("partial_rows", None)
                job["error"] = "任务输出超过保存限制，未封存为成功；已保留进度和预算预占。"
        finally:
            with self.lock:
                job["finished_at"] = now()
                # Check the actual pretty-printed on-disk size, including room
                # for the final event, before sealing. Never leave an orphaned
                # running job when a large engine result exceeds export limits.
                if len(json.dumps(job, ensure_ascii=False, indent=2, allow_nan=False).encode()) > MAX_JOB_BYTES - 8192:
                    job["result"] = None
                    job.pop("partial_rows", None)
                    job["engine"] = {}
                    job.update(status="failed", error="任务输出超过保存与导出限制；保留进度及费用记录，未产生完整检测结果。")
                job["progress"].update(stage=job["status"], message="任务已完成" if job["status"] == "completed" else "任务结束；请查看状态与未完成原因")
                job["budget"] = self.budget()
                chain.append("host", job["kind"], "integration_finished", job["status"], "封存已取得的任务结果", {"result_digest": digest(payload(job))})
                job["events"] = deepcopy(chain.events)
                job["audit"] = verify_job(job)
                try:
                    self._save(job)
                except (OSError, ValueError, TypeError):
                    job.update(status="failed", error="最终检查点未写入磁盘，当前仅有内存状态；请检查磁盘空间和目录权限。费用预占未自动释放。", persistence_error=True)
                    job["audit"] = {"valid": False, "sealed": False, "errors": ["最终结果未持久化，不能作为完整审计包"], "note": NOTE}
                    self.jobs[identifier] = deepcopy(job)
                finally:
                    self.active.pop(identifier, None)

    def cancel(self, identifier):
        with self.lock:
            self.get(identifier)
            if identifier not in self.active:
                raise SourceError("任务已结束，无法取消", 409)
            self.active[identifier]["cancel"].set()
            self.jobs[identifier]["progress"].update(stage="cancelling", message="已请求取消，等待子进程退出")
            self._save(self.jobs[identifier])
            return self.get(identifier)

    def close(self):
        with self.lock:
            threads = [entry["thread"] for entry in self.active.values()]
            for entry in self.active.values():
                entry["cancel"].set()
        for thread in threads:
            thread.join(timeout=5)
