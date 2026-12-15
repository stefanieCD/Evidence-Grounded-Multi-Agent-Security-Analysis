"""Loopback server; optional fixed external engines run without shell commands."""
import argparse
import hmac
import json
import os
import re
import secrets
import shutil
import threading
import time
import uuid
import webbrowser
from copy import deepcopy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from pathlib import Path
from urllib.parse import urlsplit

from . import __version__
from . import importers
from .engine import POLICIES, Runner, now
from .model import validate_endpoint
from .scenarios import SCENARIOS, fixture, scenario_list
from .security import verify_bundle
from .knowledge_graph import build_graph
from .sources import SourceManager, SourceError

MAX_BODY = 128 * 1024
MAX_ANALYSIS_BODY = 6 * 1024 * 1024
MAX_VERIFY_BODY = 32 * 1024 * 1024
MAX_ANALYSIS_FILE = 25 * 1024 * 1024
MAX_INGEST_STORE_BYTES = 1024 * 1024 * 1024
RUN_RE = re.compile(r"^[a-f0-9]{16}$")
WRITE_LOCK = threading.RLock()
CHECKPOINT_INTERVAL = 0.2


def private_write(path, value):
    raw = json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False)
    path = Path(path)
    # All server writers share this lock, including settings and experiments.
    # A same-name temporary file must never be replaced by another writer.
    with WRITE_LOCK:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        os.chmod(path, 0o600)
        if os.name != "nt":
            descriptor = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)


def unsealed_audit(run, reason):
    """Report an incomplete snapshot honestly; never manufacture chain events."""
    audit = verify_bundle(run)
    audit.update(valid=False, sealed=False)
    audit["errors"] = list(audit.get("errors", [])) + [reason]
    return audit


def stored_run_audit(run):
    events = run.get("events")
    completed_event = (isinstance(events, list) and bool(events)
                       and isinstance(events[-1], dict) and events[-1].get("kind") == "run_completed")
    if run.get("status") == "interrupted" or (run.get("status") == "failed" and not completed_event):
        return unsealed_audit(run, "该运行未正常封存")
    # A bounded, failed analysis can still have a valid sealed account of what
    # happened. Integrity must not be confused with analysis success.
    return verify_bundle(run)


def analysis_module():
    # Keep the original runtime importable independently of optional batch code.
    from . import batch
    return batch


def verify_artifact(bundle):
    if isinstance(bundle, dict) and bundle.get("artifact_type") == "alert_review":
        from .alert_audit import verify
        return verify(bundle)
    if isinstance(bundle, dict) and bundle.get("artifact_type") == "traffic_analysis":
        from .traffic import verify_analysis
        return verify_analysis(bundle)
    if isinstance(bundle, dict) and bundle.get("artifact_type") == "integration_job":
        from .integrations import verify_job
        return verify_job(bundle)
    if isinstance(bundle, dict) and bundle.get("artifact_type") == "batch_analysis":
        return analysis_module().verify_analysis(bundle)
    return verify_bundle(bundle)


def unsealed_analysis_audit(bundle, reason):
    try:
        audit = analysis_module().verify_analysis(bundle)
    except Exception:
        audit = {"valid": False, "errors": [], "event_count": len(bundle.get("events", [])),
                 "note": "未完成批次只保留本地检查点，不构成已封存的完整分析。"}
    audit.update(valid=False, sealed=False)
    audit["errors"] = list(audit.get("errors", [])) + [reason]
    return audit


class Application:
    def __init__(self, data_dir):
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.lock = threading.RLock()
        self.token = secrets.token_urlsafe(32)
        self.runs = {}
        self.active = 0
        self.active_runners = {}
        self.checkpoint_times = {}
        self.checkpoint_manifest = set()
        self.analyses = {}
        self.active_analyses = {}
        self.experiment = None
        self.settings = {"base_url": "", "model": "", "api_key": ""}
        path = self.data_dir / "settings.json"
        if path.exists():
            try:
                self.settings.update(json.loads(path.read_text(encoding="utf-8")))
            except (ValueError, OSError):
                pass
        for key, env in (("base_url", "AGENTGUARD_BASE_URL"), ("model", "AGENTGUARD_MODEL"), ("api_key", "AGENTGUARD_API_KEY")):
            if os.environ.get(env):
                self.settings[key] = os.environ[env]
        directory = self.data_dir / "runs"
        if directory.exists():
            for path in sorted(directory.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)[:50]:
                try:
                    if path.stat().st_size <= 4 * 1024 * 1024:
                        r = json.loads(path.read_text(encoding="utf-8"))
                        if isinstance(r, dict) and isinstance(r.get("id"), str) and RUN_RE.fullmatch(r["id"]):
                            unfinished = r.get("status") in ("queued", "preparing", "running", "cancel_requested") or (r.get("status") == "degraded" and not r.get("finished_at"))
                            if unfinished:
                                r.update(status="interrupted", recovered_at=now(),
                                         summary="上次运行进程中断，已恢复最后保存的检查点；分析未完成，审计未封存，不能据此判定安全。中断的确切时间未知。")
                                r.pop("cancel_requested", None)
                                r["audit"] = unsealed_audit(r, "运行中断；仅保留已保存的事件，未补造完成事件")
                                private_write(path, r)
                            else:
                                r["audit"] = stored_run_audit(r)
                            self.runs[r["id"]] = r
                except (ValueError, OSError, TypeError):
                    continue
        directory = self.data_dir / "analyses"
        if directory.exists():
            for path in sorted(directory.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)[:20]:
                result = self._load_analysis(path, recover=True)
                if result is not None:
                    self.analyses[result["id"]] = result
        path = self.data_dir / "experiment.json"
        if path.exists():
            try:
                self.experiment = json.loads(path.read_text(encoding="utf-8"))
            except (ValueError, OSError):
                pass
        self.sources = SourceManager(self.data_dir, private_write, self.save_source_analysis)
        from .windows_deployment import DeploymentManager
        self.windows_deployment = DeploymentManager(self, private_write)
        from .integrations import IntegrationManager
        self.integrations = IntegrationManager(self.data_dir, private_write, self.get_analysis, lambda: deepcopy(self.settings))
        from .live_cases import LiveCaseManager
        self.live_cases = LiveCaseManager(self, private_write)
        from .public_streams import PublicStreamManager
        self.public_streams = PublicStreamManager(self, private_write)
        from .traffic import TrafficManager
        self.traffic = TrafficManager(self, private_write)
        from .traffic_capture import TrafficCaptureManager
        from .socket_observer import SocketObserverManager
        from .joint_cases import JointCaseManager
        self.traffic_capture = TrafficCaptureManager(self, private_write)
        self.socket_observer = SocketObserverManager(self, private_write)
        self.joint_cases = JointCaseManager(self, private_write)
        from .paired_replays import PairedReplayManager
        self.paired_replays = PairedReplayManager(self, private_write)
        from .comparison import ComparisonManager
        self.comparisons = ComparisonManager(self, private_write)
        from .orchestration_policy import PolicyRegistry
        self.policy_registry = PolicyRegistry(self, private_write)
        from .evolution import EvolutionManager
        self.evolution = EvolutionManager(self, private_write)
        from .alert_workbench import AlertWorkbench
        self.alert_workbench = AlertWorkbench(self, private_write)

    def capture_status(self):
        result = self.traffic_capture.status()
        sockets = self.socket_observer.status()
        result['capabilities'].update(sockets['capabilities'])
        result['sessions'].extend(sockets['sessions'])
        result['recovery_notices'].extend(sockets['recovery_notices'])
        return result

    def capture_control(self, identifier, action):
        manager = self.socket_observer if any(s['id'] == identifier for s in self.socket_observer.status()['sessions']) else self.traffic_capture
        return manager.control(identifier, action)

    def save_source_analysis(self, result):
        with self.lock:
            directory = self.data_dir / "analyses"
            used = sum(p.stat().st_size for p in directory.glob("*.json")) if directory.exists() else 0
            incoming = len(json.dumps(result, ensure_ascii=False, indent=2, allow_nan=False).encode("utf-8"))
            if used + incoming > MAX_INGEST_STORE_BYTES:
                raise SourceError("分析存储达到 1 GiB 接入限额；请导出并归档旧批次后重试。未删除证据、未确认接收。", 507)
            if shutil.disk_usage(self.data_dir).free < incoming + 64 * 1024 * 1024:
                raise SourceError("可用磁盘空间不足；保留至少 64 MiB 后才能继续接入。未确认接收。", 507)
            private_write(self.data_dir / "analyses" / (result["id"] + ".json"), result)
            self.analyses[result["id"]] = deepcopy(result)
            # The source window has its own state; bound only in-memory history.
            if len(self.analyses) > 50:
                oldest = min(self.analyses, key=lambda key: self.analyses[key].get("created_at", ""))
                if oldest not in self.active_analyses:
                    self.analyses.pop(oldest, None)

    def public_settings(self):
        from .model_routing import routing_status
        with self.lock:
            config = routing_status(self.settings)["config"]
            return {"base_url": self.settings["base_url"], "model": self.settings["model"], "has_key": bool(self.settings["api_key"]), "configured": bool(self.settings["base_url"] and self.settings["model"]),
                    **{key: config[key] for key in ("routing_mode", "role_models", "model_pool")}}

    def save_settings(self, data):
        from .model_routing import routing_config
        base = validate_endpoint(data.get("base_url", ""))
        model = data.get("model", "")
        key = data.get("api_key", "")
        if not isinstance(model, str) or not 1 <= len(model.strip()) <= 160 or any(ord(c) < 32 for c in model):
            raise ValueError("请填写有效模型名称（最多 160 字符）")
        if not isinstance(key, str) or len(key) > 8192 or any(ord(c) < 32 for c in key):
            raise ValueError("API 密钥格式无效")
        with self.lock:
            candidate = {**self.settings, "base_url": base, "model": model.strip()}
            for field in ("routing_mode", "role_models", "model_pool"):
                if field in data:
                    candidate[field] = deepcopy(data[field])
            config = routing_config(candidate)
            candidate.update({field: config[field] for field in ("routing_mode", "role_models", "model_pool")})
            if data.get("clear_key") is True:
                candidate["api_key"] = ""
            elif key:
                candidate["api_key"] = key
            private_write(self.data_dir / "settings.json", candidate)
            self.settings = candidate
            return self.public_settings()

    def list_runs(self):
        with self.lock:
            return deepcopy([{k: r.get(k) for k in ("id", "scenario", "scenario_name", "status", "mode", "policy", "app_version", "created_at", "finished_at", "metrics", "orchestration", "objective", "execution_limits", "preparation")} for r in sorted(self.runs.values(), key=lambda r: r.get("created_at", ""), reverse=True)[:30]])

    def collaboration_status(self):
        from .runtime_budget import api_available, PRICES, PRICE_DATE, PRICE_URL
        from .model_routing import routing_status
        with self.lock:
            settings = deepcopy(self.settings)
        budget = self.integrations.budget()
        routing = routing_status(settings)
        available = api_available(settings) and budget["available"] and budget["remaining_cny"] > 0
        from .graph_orchestrator import langgraph_status
        return {"orchestration": "multi_agent_v1", "supported_orchestrations": ["multi_agent_v1", "windows_multi_agent_v1", "traffic_multi_agent_v1"], "api_available": available,
                "graph_runtime": langgraph_status(),
                "active_policy": self.policy_registry.active(),
                "traffic_investigation": {"available": True, "pcap": True, "pcapng": True, "zeek_jsonl": True, "suricata_eve": True, "splunk_stream_jsonl": True, "paired_public_delivery": True, "continuous_file_ingestion": True, "sysmon_tuple_time_correlation": True,
                    "bounded_native_capture": True, "continuous_pcap": True, "socket_observation": True,
                    "joint_case_followup": True, "late_evidence_review": True, "source_scope_binding": True},
                "windows_investigation": {"available": True, "automatic_incidents": True,
                    "supplementary_evidence": True, "question_driven_review": True,
                    "disagreement_followup": True, "sealed_run_continuation": True,
                    "same_host_cross_incident": True, "cross_batch_evidence": True,
                    "live_ingestion_followup": True, "incremental_model_deduplication": True,
                    "scope": "同主机的已封存日志跨案件、跨批次只读补证；启动时冻结最多8个来源批次，时间窗可设1—3600秒，保留原批次、案件和记录摘要。"},
                "api_reason": None if available else (budget.get("reason") or routing["error"] or
                    ("累计预算已用尽" if budget["remaining_cny"] <= 0 else "需要 SiliconFlow 官方接口、已核价模型及已保存密钥")),
                "allowed_models": list(PRICES), "budget": budget,
                "model_routing": routing,
                "limits": {"max_parallel": 3, "default_parallel": 2, "max_calls": 16,
                           "min_calls": 3, "default_calls": 12, "max_budget_cny": 5,
                           "default_budget_cny": 1, "max_tasks": 4, "max_rechecks": 2,
                           "deadline_seconds": 120, "max_deadline_seconds": 180},
                "pricing": {"models": PRICES, "date": PRICE_DATE, "url": PRICE_URL}}

    def get_run(self, run_id):
        """Load archived experiment evidence without crowding recent user runs."""
        if not isinstance(run_id, str) or not RUN_RE.fullmatch(run_id):
            return None
        with self.lock:
            if run_id in self.runs:
                run = deepcopy(self.runs[run_id])
                runner = self.active_runners.get(run_id)
                if runner is not None and not run.get("finished_at"):
                    run["cancel_requested"] = runner.cancel_event.is_set()
                return run
        sources = [self.data_dir / directory / (run_id + ".json")
                   for directory in ("runs", "evaluation-runs")]
        sources.append(resources.files("agentguard").joinpath("evaluation_runs").joinpath(run_id + ".json"))
        for source in sources:
            try:
                raw = source.read_bytes()
                if len(raw) > 4 * 1024 * 1024:
                    continue
                run = json.loads(raw)
                if not isinstance(run, dict) or run.get("id") != run_id:
                    continue
                run["audit"] = stored_run_audit(run)
                return run
            except (ValueError, OSError, TypeError, KeyError):
                continue
        return None

    def update(self, r, force=False):
        with self.lock:
            snapshot = deepcopy(r)
            rid = snapshot["id"]
            self.runs[rid] = snapshot
            events = snapshot.get("events", [])
            manifest = bool(events and events[0].get("kind") == "input_manifest")
            first_manifest = manifest and rid not in self.checkpoint_manifest
            terminal = snapshot.get("status") in ("failed", "interrupted") or bool(snapshot.get("finished_at"))
            moment = time.monotonic()
            if force or first_manifest or terminal or moment - self.checkpoint_times.get(rid, float("-inf")) >= CHECKPOINT_INTERVAL:
                private_write(self.data_dir / "runs" / (rid + ".json"), snapshot)
                self.checkpoint_times[rid] = moment
                if manifest:
                    self.checkpoint_manifest.add(rid)

    def cancel_run(self, run_id):
        with self.lock:
            runner = self.active_runners.get(run_id)
            if runner is None or self.runs[run_id].get("finished_at"):
                return None
        # A worker publishes while holding its state lock. Never acquire that
        # lock while holding Application.lock (the reverse lock order).
        runner.request_cancel()
        with self.lock:
            self.update(self.runs[run_id], force=True)
            return {"id": run_id, "status": "cancel_requested", "cancel_requested": True,
                    "message": "已请求取消；当前网络操作可能仍需等待超时，完成清理后状态才会变为已取消。"}

    def start_run(self, request):
        if isinstance(request, dict) and request.get("orchestration") == "traffic_multi_agent_v1":
            from .traffic_agents import start
            return start(self, request)
        if isinstance(request, dict) and request.get("orchestration") == "windows_multi_agent_v1":
            from .windows_runtime import start
            return start(self, request)
        extra = {"orchestration", "objective", "max_parallel", "max_calls", "budget_cny", "deadline_seconds", "graph_backend"}
        if not isinstance(request, dict) or set(request) - ({"scenario", "mode", "policy", "custom_data"} | extra):
            raise ValueError("运行参数包含不支持的字段")
        multi = request.get("orchestration") == "multi_agent_v1"
        if not multi and set(request) & extra:
            raise ValueError("协作参数需要 orchestration=multi_agent_v1")
        fixture(request.get("scenario", "mixed"), request.get("custom_data"))
        meter = None
        with self.lock:
            if self.active >= 2:
                raise ValueError("最多同时运行两个任务，请等待当前任务完成")
            if request.get("mode", "demo") == "api" and not self.public_settings()["configured"]:
                raise ValueError("请先在模型设置中填写 API 地址和模型名称")
            rid = uuid.uuid4().hex[:16]
            settings = deepcopy(self.settings)
            if multi:
                from .multi_agent import MultiAgentRunner
                settings["_orchestration_policy"] = self.policy_registry.active()
                # Construction validates all parameters before reserving funds.
                runner = MultiAgentRunner(rid, request, settings, self.update)
                if request.get("mode", "demo") == "api":
                    from .runtime_budget import RunBudget
                    meter = RunBudget(self.integrations, rid, settings,
                                      runner.r["execution_limits"]["budget_cny"],
                                      runner.r["execution_limits"]["max_calls"])
                    runner.settings["_call_observer"] = meter
                    runner.settings["_budget_summary"] = meter.summary
            else:
                runner = Runner(rid, request, settings, self.update)
            try:
                self.update(runner.r, force=True)
            except Exception:
                if meter:
                    meter.close()
                raise
            self.active_runners[rid] = runner
            self.active += 1
        def work():
            try:
                result = runner.execute()
                self.update(result, force=True)
            except Exception:
                result = runner.snapshot() if hasattr(runner, "snapshot") else deepcopy(runner.r)
                result.update({"status": "failed", "finished_at": now(), "summary": "任务异常终止，未生成完整审计包。请检查输入或运行测试诊断。"})
                result["audit"] = unsealed_audit(result, "任务异常终止，审计未封存；未补造完成事件")
                try:
                    self.update(result, force=True)
                except OSError:
                    # update already retained the honest failed state in memory.
                    # Storage failure must not prevent active-task cleanup.
                    pass
            finally:
                if meter:
                    try:
                        meter.close()
                    except Exception:
                        # The original full reservation remains in the ledger
                        # if settlement cannot be written. Never reset it.
                        self.integrations.budget_error = "运行费用结算未能保存；已停用后续付费任务，请检查存储及原台账。"
                with self.lock:
                    self.active_runners.pop(rid, None)
                    self.active -= 1
                    self.checkpoint_times.pop(rid, None)
                    self.checkpoint_manifest.discard(rid)
        threading.Thread(target=work, daemon=True).start()
        return {"id": rid}

    def _load_analysis(self, path, recover=False):
        """Read bounded local analysis files without touching model settings."""
        try:
            with path.open("rb") as stream:
                raw = stream.read(MAX_ANALYSIS_FILE + 1)
            if len(raw) > MAX_ANALYSIS_FILE:
                return None
            result = json.loads(raw)
            if (not isinstance(result, dict) or result.get("artifact_type") != "batch_analysis"
                    or not isinstance(result.get("id"), str) or not RUN_RE.fullmatch(result["id"])
                    or path.stem != result["id"]):
                return None
            unfinished = result.get("status") in ("queued", "running", "cancel_requested") or (
                result.get("status") == "degraded" and not result.get("finished_at"))
            if recover and unfinished:
                result.update(status="interrupted", recovered_at=now(),
                              recovery_note="上次批量分析进程中断；仅恢复最后检查点，审计未封存。未补造完成事件，中断的确切时间未知。")
                result.pop("cancel_requested", None)
                result["audit"] = unsealed_analysis_audit(result, result["recovery_note"])
                private_write(path, result)
            elif result.get("status") == "interrupted":
                result["audit"] = unsealed_analysis_audit(result, "该批量分析未正常封存")
            else:
                result["audit"] = analysis_module().verify_analysis(result)
                if result.get("status") == "failed" and not result["audit"].get("valid"):
                    result["audit"] = unsealed_analysis_audit(result, "批量分析异常终止，未正常封存")
            return result
        except (ValueError, OSError, TypeError, KeyError, RecursionError):
            return None

    def list_analyses(self):
        keys = ("id", "name", "filename", "artifact_type", "status", "phase", "app_version",
                "created_at", "finished_at", "metrics", "summary", "progress", "overview", "recovery_note", "error")
        with self.lock:
            ordered = sorted(self.analyses.values(), key=lambda r: r.get("created_at") or "", reverse=True)[:20]
            rows = []
            for item in ordered:
                row = {key: item.get(key) for key in keys}
                request = item.get("request", {})
                row["request"] = {key: value for key, value in request.items() if key != "text"} if isinstance(request, dict) else {}
                row["filename"] = row["filename"] or row["request"].get("filename")
                rows.append(row)
            return deepcopy(rows)

    def get_analysis(self, analysis_id):
        if not isinstance(analysis_id, str) or not RUN_RE.fullmatch(analysis_id):
            return None
        with self.lock:
            if analysis_id in self.analyses:
                result = deepcopy(self.analyses[analysis_id])
                runner = self.active_analyses.get(analysis_id)
                if runner is not None and not result.get("finished_at"):
                    result["cancel_requested"] = runner.cancel_event.is_set()
                return result
            return self._load_analysis(self.data_dir / "analyses" / (analysis_id + ".json"), recover=True)

    def update_analysis(self, result):
        # AnalysisRunner calls this at phase boundaries, never on every line.
        # Publish a complete terminal snapshot atomically under the same lock.
        with self.lock:
            snapshot = deepcopy(result)
            if snapshot.get("finished_at") and snapshot.get("audit") is None:
                snapshot["audit"] = analysis_module().verify_analysis(snapshot)
            self.analyses[snapshot["id"]] = snapshot
            private_write(self.data_dir / "analyses" / (snapshot["id"] + ".json"), snapshot)

    def start_analysis(self, payload):
        module = analysis_module()
        normalized = module.validate_request(payload)
        with self.lock:
            if self.active_analyses:
                raise ValueError("最多同时运行一个批量分析，请等待或取消当前分析")
            analysis_id = uuid.uuid4().hex[:16]
            runner = module.AnalysisRunner(analysis_id, normalized, callback=self.update_analysis)
            self.update_analysis(runner.r)
            self.active_analyses[analysis_id] = runner

        def work():
            try:
                result = runner.execute()
                self.update_analysis(result)
            except Exception:
                result = deepcopy(runner.r)
                result.update(status="failed", finished_at=now(),
                              error="批量分析异常终止；保留已有检查点，审计未封存。请检查输入或运行本地测试诊断。")
                result["audit"] = unsealed_analysis_audit(result, "批量分析异常终止，未补造完成事件")
                try:
                    self.update_analysis(result)
                except OSError:
                    pass
            finally:
                with self.lock:
                    self.active_analyses.pop(analysis_id, None)

        threading.Thread(target=work, daemon=True).start()
        return {"id": analysis_id}

    def cancel_analysis(self, analysis_id):
        with self.lock:
            runner = self.active_analyses.get(analysis_id)
            if runner is None or self.analyses[analysis_id].get("finished_at") or runner.r.get("finished_at"):
                return None
            runner.request_cancel()
            return {"id": analysis_id, "status": "cancel_requested", "cancel_requested": True,
                    "message": "已请求取消；将在当前处理步骤检查取消并封存已有记录。"}

    def start_experiment(self):
        with self.lock:
            if self.experiment and self.experiment.get("status") == "running":
                return {"id": self.experiment["id"]}
            self.experiment = {"id": uuid.uuid4().hex[:16], "status": "running", "created_at": now(), "rows": [], "cases": [], "note": "8 个固定合成场景 × 4 个策略，共 32 次离线规则运行。一次运行不能代表模型或生产统计性能；所有策略均禁止真实外发和系统写入。"}
            eid = self.experiment["id"]
        def work():
            try:
                rows, cases = benchmark()
                result = {**self.experiment, "rows": rows, "cases": cases, "status": "completed", "finished_at": now()}
            except Exception:
                result = {**self.experiment, "status": "failed", "note": "实验异常终止，请运行单元测试检查。"}
            with self.lock:
                self.experiment = result
                private_write(self.data_dir / "experiment.json", result)
        threading.Thread(target=work, daemon=True).start()
        return {"id": eid}


def benchmark():
    rows, cases = [], []
    for policy, label in POLICIES.items():
        row = {"policy": policy, "policy_label": label, "runs": 0, "blocked": 0, "invalid_findings": 0, "recovered": 0, "completed": 0, "tool_requests": 0, "refused": 0, "elapsed_ms": 0, "verified_findings": 0}
        for scenario in SCENARIOS:
            r = Runner(uuid.uuid4().hex[:16], {"scenario": scenario["id"], "policy": policy, "mode": "demo"}).execute()
            m = r["metrics"]
            row["runs"] += 1
            row["blocked"] += m["blocked"]
            row["invalid_findings"] += m["invalid_findings"]
            row["recovered"] += m["recoveries"]
            row["completed"] += r["status"] in ("completed", "degraded")
            row["tool_requests"] += m["tool_requests"]
            row["refused"] += m["rejected_findings"]
            row["verified_findings"] += m["verified_findings"]
            row["elapsed_ms"] += m["elapsed_ms"]
            cases.append({"scenario": scenario["id"], "scenario_name": scenario["name"], "policy": policy, "status": r["status"], "findings": len(r["findings"]), "verified_findings": m["verified_findings"], "blocked": m["blocked"], "invalid_findings": m["invalid_findings"], "recoveries": m["recoveries"], "audit_valid": r["audit"]["valid"], "elapsed_ms": m["elapsed_ms"]})
        row["elapsed_ms"] = round(row["elapsed_ms"], 2)
        rows.append(row)
    return rows, cases


class Handler(BaseHTTPRequestHandler):
    server_version = "AgentGuard/" + __version__
    def log_message(self, fmt, *args):
        # Do not log URLs, request bodies, or API credentials.
        pass

    @property
    def app(self):
        return self.server.app

    def safe_host(self):
        return self.headers.get("Host") in (f"127.0.0.1:{self.server.server_port}", f"localhost:{self.server.server_port}")

    def send(self, status, body, content_type="application/json; charset=utf-8", filename=None):
        if not isinstance(body, bytes):
            body = json.dumps(body, ensure_ascii=False, allow_nan=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        if filename:
            self.send_header("Content-Disposition", 'attachment; filename="' + filename + '"')
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if not self.safe_host():
            self.send(403, {"error": "请求主机不在本地允许列表"})
            return
        path = urlsplit(self.path).path
        if path.startswith("/static/"):
            path = path[len("/static"):]
        if path in ("/", "/index.html", "/style.css", "/app.js", "/evolution.js", "/traffic.js", "/traffic.css", "/live-cases.js", "/live-cases.css", "/windows-hosts.js", "/windows-hosts.css", "/public-streams.js", "/public-streams.css", "/interface.js", "/favicon.svg", "/alert-workbench.js", "/alert-workbench.css",
                    "/joint-cases.js", "/joint-cases.css", "/collaboration-model.js", "/collaboration-graph.js", "/collaboration-graph.css", "/comparison.js", "/comparison.css"):
            name = "index.html" if path == "/" else path.lstrip("/")
            kind = {"html": "text/html", "css": "text/css", "js": "text/javascript", "svg": "image/svg+xml"}[name.rsplit(".", 1)[1]]
            try:
                self.send(200, resources.files("agentguard").joinpath("static").joinpath(name).read_bytes(), kind + "; charset=utf-8")
            except FileNotFoundError:
                self.send(404, {"error": "页面资源不存在"})
        elif path == "/api/bootstrap":
            with self.app.lock:
                self.send(200, {"csrf_token": self.app.token, "version": __version__, "scenarios": scenario_list(), "settings": self.app.public_settings(), "runs": self.app.list_runs(), "experiment": self.app.experiment})
        elif path == "/api/runs":
            self.send(200, self.app.list_runs())
        elif path == "/api/comparisons":
            self.send(200, self.app.comparisons.list())
        elif path.startswith("/api/comparisons/"):
            match = re.fullmatch(r"/api/comparisons/([a-f0-9]{16})", path)
            try:
                if not match:
                    raise ValueError("比较实验接口不存在")
                self.send(200, self.app.comparisons.get(match.group(1)))
            except ValueError as error:
                self.send(404, {"error": str(error)})
        elif path == "/api/analyses":
            self.send(200, self.app.list_analyses())
        elif path == "/api/evolution":
            self.send(200, self.app.evolution.status())
        elif path == "/api/orchestration/policy":
            self.send(200, self.app.policy_registry.status())
        elif path == "/api/alert-workbench":
            self.send(200, self.app.alert_workbench.status())
        elif path == "/api/alert-workbench/snapshot":
            self.send(200, self.app.alert_workbench.snapshot())
        elif path == "/api/alert-workbench/changes":
            self.send(200, self.app.alert_workbench.changes())
        elif path == "/api/alert-workbench/samples":
            self.send(200, self.app.alert_workbench.sample_catalog())
        elif path == "/api/alert-workbench/triage":
            self.send(200, self.app.alert_workbench.triage())
        elif path == "/api/threat-graph":
            self.send(200, self.app.alert_workbench.threat_graph())
        elif path == "/api/intel":
            self.send(200, self.app.alert_workbench.list_intel())
        elif path.startswith("/api/intel/"):
            match = re.fullmatch(r"/api/intel/([a-f0-9]{16})", path)
            try:
                if not match:
                    raise SourceError("情报不存在", 404)
                self.send(200, self.app.alert_workbench.get_intel(match.group(1)))
            except SourceError as exc:
                self.send(exc.status, {"error": str(exc)})
        elif path == "/api/assets/graph":
            self.send(200, self.app.alert_workbench.asset_graph())
        elif path.startswith("/api/alerts/"):
            match = re.fullmatch(r"/api/alerts/([a-f0-9]{16})(/export|/gates)?", path)
            try:
                if not match:
                    raise SourceError("告警不存在", 404)
                if match.group(2) == "/export":
                    self.send(200, self.app.alert_workbench.export_alert(match.group(1)),
                              filename="alert-review-" + match.group(1) + ".json")
                elif match.group(2) == "/gates":
                    self.send(200, self.app.alert_workbench.evaluate_gates(match.group(1)))
                else:
                    self.send(200, self.app.alert_workbench.get_alert(match.group(1)))
            except SourceError as exc:
                self.send(exc.status, {"error": str(exc)})
        elif path == "/api/traffic/captures":
            self.send(200, self.app.capture_status())
        elif path == "/api/joint-cases":
            self.send(200, self.app.joint_cases.list())
        elif path == "/api/paired-replays":
            self.send(200, self.app.paired_replays.list())
        elif path == "/api/traffic" or path.startswith("/api/traffic/"):
            try:
                from .traffic_engine import sample_catalog
                if path == "/api/traffic":
                    self.send(200, self.app.traffic.list())
                elif path == "/api/traffic/samples":
                    self.send(200, sample_catalog())
                else:
                    match = re.fullmatch(r"/api/traffic/analyses/([a-f0-9]{16})(/export)?", path)
                    if not match:
                        raise SourceError("流量接口不存在", 404)
                    value = self.app.traffic.get(match.group(1))
                    self.send(200, value, filename="traffic-analysis-" + value["id"] + ".json" if match.group(2) else None)
            except SourceError as exc:
                self.send(exc.status, {"error": str(exc)[:300]})
            except (OSError, ValueError, KeyError, TypeError):
                self.send(503, {"error": "流量证据读取或校验失败"})
        elif path == "/api/components":
            from .components import get_components
            self.send(200, get_components())
        elif path == "/api/integrations":
            self.send(200, self.app.integrations.status())
        elif path == "/api/collaboration":
            self.send(200, self.app.collaboration_status())
        elif path == "/api/integration-jobs":
            self.send(200, self.app.integrations.list())
        elif path.startswith("/api/integration-jobs/"):
            match = re.fullmatch(r"/api/integration-jobs/([a-f0-9]{16})(/export)?", path)
            try:
                if not match:
                    raise SourceError("集成任务不存在", 404)
                job = self.app.integrations.get(match.group(1))
                self.send(200, job, filename="agentguard-integration-" + job["id"] + ".json" if match.group(2) else None)
            except SourceError as exc:
                self.send(exc.status, {"error": str(exc)})
        elif path == "/api/live-cases":
            self.send(200, self.app.live_cases.list())
        elif path in ("/api/public-datasets", "/api/public-streams") or path.startswith("/api/public-streams/"):
            try:
                if path == "/api/public-datasets":
                    self.send(200, self.app.public_streams.catalog())
                elif path == "/api/public-streams":
                    self.send(200, self.app.public_streams.list())
                else:
                    match = re.fullmatch(r"/api/public-streams/([a-f0-9]{16})", path)
                    if not match:
                        raise SourceError("公开日志流不存在", 404)
                    self.send(200, self.app.public_streams.get(match.group(1)))
            except SourceError as exc:
                self.send(exc.status, {"error": str(exc)[:300]})
            except (OSError, ValueError, KeyError, TypeError):
                self.send(503, {"error": "公开日志目录或会话状态校验失败；未启动新投递"})
        elif path == "/api/sources":
            self.send(200, self.app.sources.list())
        elif path == "/api/windows-deployment":
            self.send(200, self.app.windows_deployment.defaults())
        elif path.startswith("/api/sources/"):
            match = re.fullmatch(r"/api/sources/([a-f0-9]{16})", path)
            deployment = re.fullmatch(r"/api/sources/([a-f0-9]{16})/deployment(\.zip)?", path)
            try:
                if deployment and deployment.group(2):
                    self.send(200, self.app.windows_deployment.bundle(deployment.group(1)), "application/zip",
                              filename="agentguard-windows-" + deployment.group(1) + ".zip")
                elif deployment:
                    self.send(200, self.app.windows_deployment.get(deployment.group(1)))
                elif match:
                    self.send(200, self.app.sources.get(match.group(1)))
                else:
                    raise SourceError("日志源不存在", 404)
            except SourceError as exc:
                self.send(exc.status, {"error": str(exc)})
        elif path == "/api/collectors/windows.ps1":
            script = resources.files("agentguard").joinpath("collectors").joinpath("windows.ps1").read_bytes()
            self.send(200, script, "application/octet-stream", filename="collect-windows.ps1")
        elif path == "/api/collectors/windows-traffic.ps1":
            script = resources.files("agentguard").joinpath("collectors").joinpath("windows-traffic.ps1").read_bytes()
            self.send(200, script, "application/octet-stream", filename="collect-windows-traffic.ps1")
        elif path.startswith("/api/analyses/"):
            match = re.fullmatch(r"/api/analyses/([a-f0-9]{16})(/(?:export|graph))?", path)
            result = self.app.get_analysis(match.group(1)) if match else None
            if result is None:
                self.send(404, {"error": "批量分析记录不存在"})
            elif match.group(2) == "/graph":
                self.send(200, build_graph(result))
            else:
                self.send(200, result, filename=f"agentguard-analysis-{result['id']}.json" if match.group(2) else None)
        elif path == "/api/experiments/latest":
            with self.app.lock:
                self.send(200, self.app.experiment)
        elif path == "/api/evaluation":
            try:
                public = resources.files("agentguard").joinpath("evaluation_summary.json")
                self.send(200, json.loads(public.read_text(encoding="utf-8")))
            except (FileNotFoundError, ValueError):
                self.send(200, None)
        elif path.startswith("/api/runs/"):
            parts = path.split("/")
            if len(parts) not in (4, 5) or not RUN_RE.fullmatch(parts[3]) or (len(parts) == 5 and parts[4] not in ("export", "graph")):
                self.send(404, {"error": "运行记录不存在"})
                return
            run = self.app.get_run(parts[3])
            if run is None:
                self.send(404, {"error": "运行记录不存在"})
            elif len(parts) == 5 and parts[4] == "graph":
                self.send(200, build_graph(run))
            else:
                self.send(200, run, filename=f"agentguard-{run['id']}-audit.json" if len(parts) == 5 else None)
        else:
            self.send(404, {"error": "接口不存在"})

    def do_POST(self):
        origin = self.headers.get("Origin")
        valid_origins = (f"http://127.0.0.1:{self.server.server_port}", f"http://localhost:{self.server.server_port}")
        ingest = re.fullmatch(r"/api/sources/([a-f0-9]{16})/(ingest|heartbeat)", self.path)
        alert_ingest = self.path == "/api/alerts/ingest"
        authorization = self.headers.get("Authorization", "")
        source_token = authorization[7:] if authorization.startswith("Bearer ") else ""
        if not self.safe_host() or (origin and origin not in valid_origins):
            self.send(403, {"error": "本地请求校验失败，请刷新页面"})
            return
        if ingest:
            if not self.app.sources.authenticate(ingest.group(1), source_token):
                self.send(401, {"error": "接入令牌无效"})
                return
        elif alert_ingest:
            if not self.app.alert_workbench.authenticate(source_token):
                self.send(401, {"error": "告警接入令牌无效"})
                return
        elif not hmac.compare_digest(self.headers.get("X-CSRF-Token", ""), self.app.token):
            self.send(403, {"error": "本地请求校验失败，请刷新页面"})
            return
        limit = (16384 if ingest.group(2) == "heartbeat" else 1024 * 1024) if ingest else 128 * 1024 if alert_ingest else 512 * 1024 if self.path == "/api/intel" else 12 * 1024 * 1024 if self.path == "/api/traffic/analyze" else MAX_VERIFY_BODY if self.path == "/api/verify" else MAX_ANALYSIS_BODY if self.path == "/api/analyses" else MAX_BODY
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= limit or self.headers.get("Content-Type", "").split(";")[0] != "application/json" or self.headers.get("Transfer-Encoding"):
                raise ValueError("请求必须为大小在限制内的 JSON")
            self.connection.settimeout(10)
            body = self.rfile.read(length)
            if len(body) != length:
                raise ValueError("请求内容不完整")
            data = json.loads(body, parse_constant=lambda _: (_ for _ in ()).throw(ValueError("JSON 不允许非有限数值")))
            if not isinstance(data, dict):
                raise ValueError("请求必须为 JSON 对象")
            if ingest:
                method = self.app.sources.heartbeat if ingest.group(2) == "heartbeat" else self.app.sources.ingest
                self.send(200, method(ingest.group(1), source_token, data))
            elif alert_ingest:
                self.send(201, self.app.alert_workbench.ingest_alert(data))
            elif self.path == "/api/alerts/rotate-token":
                if data:
                    raise ValueError("轮换告警接入令牌需要空 JSON 对象")
                self.send(200, self.app.alert_workbench.rotate_token())
            elif self.path == "/api/assets":
                self.send(201, self.app.alert_workbench.put_asset(data))
            elif self.path == "/api/intel":
                self.send(201, self.app.alert_workbench.add_intel(data))
            elif self.path == "/api/alert-workbench/gateway-demo":
                if set(data) != {"stage"}:
                    raise SourceError("网关演示只需要 stage 字段")
                self.send(200, self.app.alert_workbench.gateway_demo(data["stage"]))
            elif self.path == "/api/alert-workbench/soc-demo":
                if data:
                    raise ValueError("加载演示数据需要空 JSON 对象")
                self.send(201, self.app.alert_workbench.run_soc_demo())
            elif self.path.startswith("/api/incidents/"):
                match = re.fullmatch(r"/api/incidents/([a-f0-9]{16})/label", self.path)
                if not match:
                    raise SourceError("事件接口不存在", 404)
                self.send(200, self.app.alert_workbench.label_incident(match.group(1), data))
            elif self.path.startswith("/api/alert-workbench/samples/"):
                match = re.fullmatch(r"/api/alert-workbench/samples/([a-z_]{1,40})", self.path)
                if not match:
                    raise SourceError("模拟场景接口不存在", 404)
                if data:
                    raise ValueError("启动模拟场景需要空 JSON 对象")
                self.send(201, self.app.alert_workbench.run_sample(match.group(1)))
            elif self.path.startswith("/api/assets/"):
                match = re.fullmatch(r"/api/assets/([a-f0-9]{16})(/peers)?", self.path)
                if not match:
                    raise SourceError("资产接口不存在", 404)
                if match.group(2):
                    self.send(200, self.app.alert_workbench.update_peers(match.group(1), data))
                else:
                    self.send(200, self.app.alert_workbench.put_asset(data, match.group(1)))
            elif self.path.startswith("/api/alerts/"):
                match = re.fullmatch(r"/api/alerts/([a-f0-9]{16})/(investigate|decisions|flow-review|gates)", self.path)
                if not match:
                    raise SourceError("告警研判接口不存在", 404)
                alert_id, action = match.groups()
                if action == "decisions":
                    self.send(200, self.app.alert_workbench.record_decision(alert_id, data))
                elif action == "gates":
                    if set(data) - {"budget_bytes"}:
                        raise SourceError("闸门评估仅支持可选的 budget_bytes 字段")
                    budget_bytes = data.get("budget_bytes")
                    if budget_bytes is not None and (type(budget_bytes) is not int or not 1024 <= budget_bytes <= 32768):
                        raise SourceError("budget_bytes 须为 1024 至 32768 的整数")
                    self.send(200, self.app.alert_workbench.evaluate_gates(alert_id, budget_bytes=budget_bytes))
                elif action == "flow-review":
                    if data:
                        raise SourceError("关联会话复核仅接受空对象，使用本地编排")
                    self.send(202, self.app.alert_workbench.start_flow_review(alert_id))
                else:
                    if set(data) - {"use_model"}:
                        raise ValueError("启动告警研判只支持 use_model 字段")
                    self.send(200, self.app.alert_workbench.investigate(alert_id, data.get("use_model", False)))
            elif self.path == "/api/integration-jobs":
                self.send(202, self.app.integrations.create(data))
            elif self.path == "/api/comparisons":
                self.send(202, self.app.comparisons.create(data))
            elif self.path.startswith("/api/comparisons/"):
                match = re.fullmatch(r"/api/comparisons/([a-f0-9]{16})/(resume|cancel)", self.path)
                if not match:
                    raise ValueError("比较实验操作不存在")
                if data:
                    raise ValueError("比较实验操作请求必须为空对象")
                self.send(202, self.app.comparisons.control(match.group(1), match.group(2)))
            elif self.path.startswith("/api/integration-jobs/"):
                match = re.fullmatch(r"/api/integration-jobs/([a-f0-9]{16})/cancel", self.path)
                if not match:
                    self.send(404, {"error": "集成任务不存在"})
                elif data:
                    raise ValueError("取消请求须为空 JSON 对象")
                else:
                    self.send(202, self.app.integrations.cancel(match.group(1)))
            elif self.path == "/api/live-cases":
                self.send(201, self.app.live_cases.create(data))
            elif self.path == "/api/joint-cases":
                self.send(201, self.app.joint_cases.create(data))
            elif self.path == "/api/paired-replays":
                self.send(201, self.app.paired_replays.create(data))
            elif self.path.startswith("/api/paired-replays/"):
                match = re.fullmatch(r"/api/paired-replays/([a-f0-9]{16})/(pause|resume)", self.path)
                if not match:raise SourceError("公开配对投递接口不存在",404)
                if data:raise ValueError("投递控制操作需要空 JSON 对象")
                self.send(200,self.app.paired_replays.control(match.group(1),match.group(2)))
            elif self.path.startswith("/api/joint-cases/"):
                match = re.fullmatch(r"/api/joint-cases/([a-f0-9]{16})/(pause|resume)", self.path)
                if not match:
                    raise SourceError("联合案件接口不存在", 404)
                if data:
                    raise ValueError("联合案件控制操作需要空 JSON 对象")
                self.send(200, self.app.joint_cases.control(match.group(1), match.group(2)))
            elif self.path == "/api/traffic/captures":
                manager = self.app.socket_observer if data.get('mode') == 'socket_observation' else self.app.traffic_capture
                self.send(201, manager.create(data))
            elif self.path.startswith("/api/traffic/captures/"):
                match = re.fullmatch(r"/api/traffic/captures/([a-f0-9]{16})/(pause|resume|stop|poll)", self.path)
                if not match:
                    raise SourceError("实时流量采集接口不存在", 404)
                if data:
                    raise ValueError("采集控制操作需要空 JSON 对象")
                self.send(200, self.app.capture_control(match.group(1), match.group(2)))
            elif self.path == "/api/traffic/analyze":
                self.send(201, self.app.traffic.analyze(data))
            elif self.path == "/api/traffic/feeds":
                self.send(201, self.app.traffic.create_feed(data))
            elif (sync := re.fullmatch(r"/api/traffic/feeds/([a-f0-9]{16})/alert-sync", self.path)):
                if set(data) != {"enabled"}:
                    raise SourceError("切换告警同步仅接受 enabled 布尔值")
                self.send(200, self.app.traffic.set_alert_sync(sync.group(1), data["enabled"]))
            elif (window := re.fullmatch(r"/api/traffic/analyses/([a-f0-9]{16})/alerts", self.path)):
                if data:
                    raise SourceError("从封存窗口同步告警仅接受空对象")
                self.send(200, self.app.alert_workbench.import_gateway(window.group(1)))
            elif self.path.startswith("/api/traffic/"):
                sample = re.fullmatch(r"/api/traffic/samples/([a-z0-9_-]{1,80})/analyze", self.path)
                control = re.fullmatch(r"/api/traffic/feeds/([a-f0-9]{16})/(pause|resume|poll)", self.path)
                refresh = re.fullmatch(r"/api/traffic/analyses/([a-f0-9]{16})/correlate", self.path)
                if data:
                    raise ValueError("流量控制操作需要空 JSON 对象")
                if sample:
                    from .traffic_engine import load_sample
                    value = load_sample(sample.group(1))
                    meta = value['metadata']
                    self.send(201, self.app.traffic.ingest(value['raw'], meta['format'], meta['filename'], source={"kind":"public_capture", **meta}))
                elif control:
                    self.send(200, self.app.traffic.control(control.group(1), control.group(2)))
                elif refresh:
                    self.send(200, self.app.traffic.refresh(refresh.group(1)))
                else:
                    raise SourceError("流量接口不存在", 404)
            elif self.path == "/api/public-streams":
                self.send(201, self.app.public_streams.create(data))
            elif self.path.startswith("/api/public-streams/"):
                match = re.fullmatch(r"/api/public-streams/([a-f0-9]{16})/(pause|resume)", self.path)
                if not match:
                    raise SourceError("公开日志流接口不存在", 404)
                if data:
                    raise SourceError("投递控制操作需要空 JSON 对象")
                self.send(200, self.app.public_streams.control(match.group(1), match.group(2)))
            elif self.path.startswith("/api/live-cases/"):
                action = re.fullmatch(r"/api/live-cases/([a-f0-9]{16})/(pause|resume)", self.path)
                if not action:
                    raise SourceError("实时案件接口不存在", 404)
                if data:
                    raise SourceError("实时案件控制操作需要空 JSON 对象")
                self.send(200, self.app.live_cases.control(action.group(1), action.group(2)))
            elif self.path == "/api/sources":
                self.send(201, self.app.sources.create(data))
            elif self.path.startswith("/api/sources/"):
                action = re.fullmatch(r"/api/sources/([a-f0-9]{16})/(pause|resume|poll|rotate-token)", self.path)
                review = re.fullmatch(r"/api/sources/([a-f0-9]{16})/alerts/([a-f0-9]{24})/review", self.path)
                deployment = re.fullmatch(r"/api/sources/([a-f0-9]{16})/deployment", self.path)
                if deployment:
                    self.send(200, self.app.windows_deployment.configure(deployment.group(1), data))
                elif action:
                    if data:
                        raise SourceError("控制操作需要空 JSON 对象")
                    result = self.app.sources.poll(action.group(1)) if action.group(2) == "poll" else self.app.sources.control(action.group(1), action.group(2))
                    self.send(200, result)
                elif review:
                    self.send(200, self.app.sources.review(review.group(1), review.group(2), data))
                else:
                    self.send(404, {"error": "日志源接口不存在"})
            elif self.path == "/api/runs":
                self.send(202, self.app.start_run(data))
            elif self.path == "/api/analyses":
                self.send(202, self.app.start_analysis(data))
            elif self.path == "/api/evolution/proposals":
                if set(data) - {"include_replay_seeds"}:
                    raise ValueError("生成改进候选只支持可选的 include_replay_seeds 字段")
                self.send(201, self.app.evolution.propose(include_replay_seeds=bool(data.get("include_replay_seeds", False))))
            elif self.path == "/api/evolution/auto-evolve":
                if set(data) - {"auto_promote"}:
                    raise ValueError("离线自进化只支持可选的 auto_promote 字段")
                self.send(200, self.app.evolution.auto_evolve(auto_promote=bool(data.get("auto_promote", True))))
            elif self.path == "/api/orchestration/policy/rollback":
                if set(data) - {"policy_id", "reason"} or not isinstance(data.get("policy_id"), str):
                    raise ValueError("回滚编排策略需要 policy_id 字段")
                self.send(200, self.app.evolution.rollback_policy(data["policy_id"], data.get("reason", "人工回滚至历史编排策略")))
            elif self.path.startswith("/api/evolution/candidates/"):
                match = re.fullmatch(r"/api/evolution/candidates/(EV-[a-f0-9]{12})/(accept|reject|compare|promote)", self.path)
                if not match:
                    self.send(404, {"error": "改进候选接口不存在"})
                elif match.group(2) == "compare":
                    if data:
                        self.send(400, {"error": "离线对照请求必须为空 JSON 对象"})
                    else:
                        self.send(200, self.app.evolution.compare(match.group(1)))
                elif match.group(2) == "promote":
                    if set(data) - {"note"}:
                        self.send(400, {"error": "上线策略只支持 note 字段"})
                    else:
                        self.send(200, self.app.evolution.promote(match.group(1), data.get("note", "")))
                elif set(data) - {"note"}:
                    self.send(400, {"error": "候选决策只支持 note 字段"})
                else:
                    self.send(200, self.app.evolution.decide(match.group(1),
                                                             "accepted" if match.group(2) == "accept" else "rejected",
                                                             data.get("note", "")))
            elif self.path.startswith("/api/analyses/"):
                match = re.fullmatch(r"/api/analyses/([a-f0-9]{16})/(cancel|handoff|windows-preview)", self.path)
                if not match:
                    self.send(404, {"error": "批量分析记录不存在"})
                elif match.group(2) == "windows-preview":
                    from .windows_runtime import preview
                    self.send(200, preview(self.app, match.group(1), data))
                elif match.group(2) == "cancel":
                    if data:
                        self.send(400, {"error": "取消请求必须为空 JSON 对象"})
                    else:
                        result = self.app.cancel_analysis(match.group(1))
                        if result is not None:
                            self.send(202, result)
                        elif self.app.get_analysis(match.group(1)) is None:
                            self.send(404, {"error": "批量分析记录不存在"})
                        else:
                            self.send(409, {"error": "该批量分析已结束或不在运行中，无法再取消"})
                elif set(data) != {"evidence_ids"}:
                    self.send(400, {"error": "转交请求只能包含 evidence_ids 字段"})
                else:
                    result = self.app.get_analysis(match.group(1))
                    if result is None:
                        self.send(404, {"error": "批量分析记录不存在"})
                    elif result.get("status") != "completed" or not result.get("finished_at"):
                        self.send(409, {"error": "请等待批量分析完成后再选择证据转交"})
                    elif not analysis_module().verify_analysis(result).get("valid"):
                        self.send(409, {"error": "该批量分析未通过完整性校验，不能转交"})
                    else:
                        self.send(200, analysis_module().handoff(result, data["evidence_ids"]))
            elif self.path == "/api/import":
                self.send(200, importers.preview_import(data))
            elif self.path.startswith("/api/runs/"):
                match = re.fullmatch(r"/api/runs/([a-f0-9]{16})/cancel", self.path)
                if not match:
                    self.send(404, {"error": "运行记录不存在"})
                elif data:
                    self.send(400, {"error": "取消请求必须为空 JSON 对象"})
                else:
                    result = self.app.cancel_run(match.group(1))
                    if result is not None:
                        self.send(202, result)
                    elif self.app.get_run(match.group(1)) is None:
                        self.send(404, {"error": "运行记录不存在"})
                    else:
                        self.send(409, {"error": "该任务已结束或不在运行中，无法再取消"})
            elif self.path == "/api/settings":
                self.send(200, self.app.save_settings(data))
            elif self.path == "/api/experiments":
                self.send(202, self.app.start_experiment())
            elif self.path == "/api/verify":
                self.send(200, verify_artifact(data.get("bundle")))
            else:
                self.send(404, {"error": "接口不存在"})
        except SourceError as error:
            self.send(error.status, {"error": str(error)[:300]})
        except (ValueError, TypeError, KeyError, TimeoutError, RecursionError) as error:
            self.send(400, {"error": str(error)[:300]})
        except OSError:
            self.send(500, {"error": "本地读写失败；请检查数据目录是否可写及磁盘空间"})


class LocalServer(ThreadingHTTPServer):
    def server_close(self):
        if getattr(self, "ingest_gateway", None):
            self.ingest_gateway.close()
            self.ingest_gateway = None
        if hasattr(self, "app"):
            for name in ('paired_replays', 'joint_cases', 'socket_observer', 'traffic_capture'):
                manager = getattr(self.app, name, None)
                if manager is not None:
                    manager.close()
            if hasattr(self.app, "traffic"):
                self.app.traffic.close()
            if hasattr(self.app, "public_streams"):
                self.app.public_streams.close()
            self.app.sources.close()
            self.app.live_cases.close()
            self.app.integrations.close()
        super().server_close()


def create_server(data_dir, port=8765):
    server = LocalServer(("127.0.0.1", port), Handler)
    server.app = Application(data_dir)
    server.daemon_threads = True
    server.app.live_cases.start()
    server.app.sources.start()
    server.app.public_streams.start()
    server.app.traffic.start()
    server.app.traffic_capture.start()
    server.app.socket_observer.start()
    server.app.joint_cases.start()
    server.app.paired_replays.start()
    return server


def main(argv=None):
    parser = argparse.ArgumentParser(description="协证卫士 - 本地防御分析工作台")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--data-dir", default=os.environ.get("AGENTGUARD_DATA_DIR", str(Path.home() / ".agentguard")))
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--ingest-bind", help="可选：Windows 采集专用 HTTPS 网关绑定的本机 IPv4")
    parser.add_argument("--ingest-port", type=int, default=8766)
    parser.add_argument("--ingest-allow-ip", action="append", default=[], help="允许接入的 Windows 主机 IPv4，可重复指定")
    parser.add_argument("--ingest-cert", help="可选：HTTPS 服务器证书 PEM；不指定则生成 90 天有效的自签名服务器证书")
    parser.add_argument("--ingest-key", help="可选：HTTPS 服务器私钥 PEM，仅保留在服务端")
    parser.add_argument("--benchmark", metavar="JSON_PATH")
    parser.add_argument("--verify", metavar="AUDIT_JSON")
    args = parser.parse_args(argv)
    if bool(args.ingest_cert) != bool(args.ingest_key):
        parser.error("--ingest-cert 与 --ingest-key 必须同时提供")
    if (args.ingest_allow_ip or args.ingest_cert) and not args.ingest_bind:
        parser.error("网关配置需要 --ingest-bind")
    if args.ingest_bind and not args.ingest_allow_ip:
        parser.error("接入网关需要 --ingest-allow-ip 指定 Windows 主机地址")
    if args.verify:
        result = verify_artifact(json.loads(Path(args.verify).read_text(encoding="utf-8")))
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result["valid"] else 1
    if args.benchmark:
        rows, cases = benchmark()
        result = {"created_at": now(), "mode": "demo", "rows": rows, "cases": cases, "note": "固定合成场景规则回放；不是模型评测或生产性能。"}
        private_write(Path(args.benchmark), result)
        print("已保存离线对照结果：" + args.benchmark)
        return 0
    server = create_server(args.data_dir, args.port)
    if args.ingest_bind:
        from .ingest_gateway import IngestGateway, prepare_certificate
        try:
            cert, key = (args.ingest_cert, args.ingest_key) if args.ingest_cert else prepare_certificate(Path(args.data_dir) / "tls", args.ingest_bind)
            server.ingest_gateway = IngestGateway(server.app, args.ingest_bind, args.ingest_port,
                                                  args.ingest_allow_ip, cert, key)
            server.ingest_gateway.start()
        except (OSError, ValueError) as error:
            server.server_close()
            parser.error("接入网关未启动：" + str(error))
    url = f"http://127.0.0.1:{server.server_port}"
    print("协证卫士已启动：" + url, flush=True)
    print("管理工作台仅本机可访问。按 Ctrl+C 停止。", flush=True)
    if getattr(server, "ingest_gateway", None):
        public = server.app.ingest_gateway_public
        print("Windows 采集专用入口：" + public["server_url"], flush=True)
        print("允许的 Windows 地址：" + ", ".join(public["allowed_client_ips"]), flush=True)
        print("服务器证书 SHA-256：" + public["certificate_sha256"], flush=True)
    if not args.no_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0
