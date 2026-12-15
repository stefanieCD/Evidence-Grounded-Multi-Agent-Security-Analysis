"""Durable, opt-in Windows follow-up scheduling after committed ingestion.

One worker serializes reservations. Source commits precede queue persistence,
which precedes run reservation, which precedes any model call. An interrupted
reservation is never automatically repeated, even when no run checkpoint exists.
"""
from copy import deepcopy
import re
import threading
import uuid

from .engine import now
from .security import digest, verify_bundle
from .sources import SourceError

IDENTIFIER = re.compile(r"[a-f0-9]{16}\Z")
MAX_WATCHES = 8
MAX_PENDING = 128
MAX_AUTO_RUNS = 20
POLL_SECONDS = 1
MAX_TIMELINE = 100


class LiveCaseManager:
    def __init__(self, app, writer):
        self.app, self.writer = app, writer
        self.path = app.data_dir / "live-cases.json"
        self.lock = threading.RLock()
        self.tick_lock = threading.Lock()
        self.stop = threading.Event()
        self.worker = None
        self.state = {"schema_version": 1, "watches": {}, "source_watermarks": {}, "receipts": []}
        self.recovery_notices = []
        if self.path.exists():
            import json
            try:
                if self.path.stat().st_size > 4 * 1024 * 1024:
                    raise ValueError("live-case state exceeds limit")
                state = json.loads(self.path.read_text(encoding="utf-8"))
                if (state.get("schema_version") != 1 or not isinstance(state.get("watches"), dict)
                        or len(state["watches"]) > MAX_WATCHES or not isinstance(state.get("source_watermarks"), dict)
                        or not isinstance(state.get("receipts"), list) or len(state["receipts"]) > 128
                        or any(not IDENTIFIER.fullmatch(k) or type(v) is not int or v < 0 for k, v in state["source_watermarks"].items())):
                    raise ValueError("invalid live-case state")
                for ident, watch in state["watches"].items():
                    if (not IDENTIFIER.fullmatch(ident) or watch.get("id") != ident
                            or not IDENTIFIER.fullmatch(watch.get("latest_run_id", ""))
                            or not isinstance(watch.get("pending"), list) or len(watch["pending"]) > MAX_PENDING
                            or watch.get("status") not in ("active", "processing", "paused", "attention", "exhausted")
                            or not isinstance(watch.get("stats"), dict) or not isinstance(watch.get("timeline"), list)
                            or not IDENTIFIER.fullmatch(watch.get("root_run_id", ""))
                            or watch.get("mode") not in ("demo", "api") or type(watch.get("enabled")) is not bool
                            or type(watch.get("max_auto_runs")) is not int or not 1 <= watch["max_auto_runs"] <= MAX_AUTO_RUNS
                            or not isinstance(watch.get("request"), dict) or watch["request"].get("mode") != watch["mode"]
                            or not isinstance(watch.get("source_ids"), list) or len(watch["source_ids"]) > 8
                            or any(not isinstance(v, str) or not IDENTIFIER.fullmatch(v) for v in watch["source_ids"])
                            or any(type(watch["stats"].get(k)) is not int or watch["stats"][k] < 0 for k in
                                   ("received_batches", "duplicate_batches", "duplicate_records", "unrelated_batches", "auto_runs", "new_records", "model_calls"))
                            or any(not isinstance(row, dict) or not IDENTIFIER.fullmatch(row.get("analysis_id", "")) for row in watch["pending"])
                            or len(watch["timeline"]) > MAX_TIMELINE):
                        raise ValueError("invalid watch")
                    inflight = watch.get("inflight")
                    if inflight is not None and (not isinstance(inflight, dict)
                            or not IDENTIFIER.fullmatch(inflight.get("run_id", ""))
                            or not IDENTIFIER.fullmatch(inflight.get("source_run_id", ""))
                            or not isinstance(inflight.get("analysis_ids"), list) or not 1 <= len(inflight["analysis_ids"]) <= 7
                            or type(inflight.get("new_records")) is not int or inflight["new_records"] < 1
                            or not isinstance(inflight.get("new_record_keys"), list)):
                        raise ValueError("invalid reservation")
                self.state = state
                changed = False
                for watch in state["watches"].values():
                    if watch.get("inflight"):
                        run = app.get_run(watch["inflight"]["run_id"])
                        if run and run.get("finished_at") and run.get("status") in ("completed", "degraded") and run.get("audit", {}).get("valid"):
                            self._finish(watch, run)
                        else:
                            watch.update(status="attention", enabled=False,
                                last_error="上次自动复核在提交或执行时中断；保留占位与原记录，不自动重发可能已计费的请求。")
                            self._event(watch, "recovery_attention", watch["last_error"], run_id=watch["inflight"]["run_id"])
                        changed = True
                if changed:
                    self._save(state)
            except (ValueError, OSError, TypeError, KeyError):
                # Do not overwrite an unreadable state and silently re-enable work.
                self.state = {"schema_version": 1, "watches": {}, "source_watermarks": {}, "receipts": []}
                self.recovery_notices.append({"code": "invalid_live_state", "message": "实时案件状态无法完整读取；自动调用已停用，原文件保留。"})

    def _save(self, state):
        self.writer(self.path, state)
        self.state = state

    @staticmethod
    def _event(watch, kind, message, **extra):
        watch["updated_at"] = now()
        watch.setdefault("timeline", []).append({"timestamp": watch["updated_at"], "kind": kind, "message": message, **extra})
        watch["timeline"] = watch["timeline"][-MAX_TIMELINE:]

    @staticmethod
    def _public(watch):
        result = deepcopy(watch)
        result["pending_analysis_ids"] = [row["analysis_id"] for row in result.pop("pending", [])]
        inflight = result.get("inflight") or {}
        result["reserved_run_id"] = inflight.get("run_id")
        result["active_run_id"] = inflight.get("run_id") if inflight.get("started") else None
        result.pop("request", None)
        return result

    def list(self):
        sources = self.app.sources.list()["sources"]
        with self.lock:
            watches = [self._public(w) for w in self.state["watches"].values()]
            for watch in watches:
                baseline = watch.get("source_duplicate_baselines", {})
                observed = [s for s in sources if s["format"] == "windows_event"
                            and (not watch["source_ids"] or s["id"] in watch["source_ids"])]
                watch["ingestion_dedup"] = {"duplicate_records": sum(max(0, s["stats"].get("duplicate_records", 0) - baseline.get(s["id"], {}).get("duplicate_records", 0)) for s in observed),
                    "duplicate_batches": sum(max(0, s["stats"].get("duplicate_batches", 0) - baseline.get(s["id"], {}).get("duplicate_batches", 0)) for s in observed),
                    "scope": "所选日志源自开启跟踪以来的接收去重；重复事件不生成新分析批次。"}
                watch["stats"].update({key: max(watch["stats"].get(key, 0), value) for key, value in watch["ingestion_dedup"].items() if key != "scope"})
            return {"watches": watches,
                    "receipts": deepcopy(self.state["receipts"][-30:]), "recovery_notices": deepcopy(self.recovery_notices),
                    "limits": {"max_watches": MAX_WATCHES, "max_pending_batches": MAX_PENDING,
                        "max_auto_runs": MAX_AUTO_RUNS, "poll_seconds": POLL_SECONDS,
                        "note": "仅跟踪开启后的 Windows 接入批次；按同主机强关联筛选，原日志时间窗固定。无新证据不调用模型；中断不自动重试。"}}

    def create(self, payload):
        if not isinstance(payload, dict) or set(payload) - {"run_id", "source_ids", "max_auto_runs"}:
            raise SourceError("实时跟踪仅支持 run_id、source_ids、max_auto_runs")
        rid = payload.get("run_id")
        if not isinstance(rid, str) or not IDENTIFIER.fullmatch(rid):
            raise SourceError("需要已完成 Windows 案件运行标识")
        run = self.app.get_run(rid)
        if (not run or run.get("orchestration") != "windows_multi_agent_v1" or not run.get("finished_at")
                or run.get("status") not in ("completed", "degraded")
                or not run.get("collaboration", {}).get("investigation") or not verify_bundle(run)["valid"]):
            raise SourceError("只能跟踪已封存并通过审计的 Windows 自动案件")
        ids, limit = payload.get("source_ids", []), payload.get("max_auto_runs", 5)
        if (not isinstance(ids, list) or len(ids) > 8
                or any(not isinstance(v, str) or not IDENTIFIER.fullmatch(v) for v in ids) or len(set(ids)) != len(ids)):
            raise SourceError("日志源须为最多 8 个不重复的标识；留空跟踪所有 Windows 接入源")
        for ident in ids:
            if self.app.sources.get(ident).get("format") != "windows_event":
                raise SourceError("实时案件仅支持 Windows/Sysmon 日志源")
        if type(limit) is not int or not 1 <= limit <= MAX_AUTO_RUNS:
            raise SourceError("自动复核上限须为 1—20 次")
        # Capture committed source counters, independent of wall-clock precision.
        # Events committed after this snapshot are eligible even in the same ms.
        source_snapshot = self.app.sources.list()["sources"]
        case = run["windows_case"]
        investigation = run["collaboration"]["investigation"]
        case_key = digest({"analysis_id": case["source"]["analysis_id"], "incident_id": investigation["incident"]["id"]})
        with self.lock:
            if self.recovery_notices:
                raise SourceError("请先恢复实时案件状态文件；未覆盖原文件", 409)
            for existing in self.state["watches"].values():
                if existing["status"] != "exhausted" and (existing.get("case_key") == case_key or rid in (existing["root_run_id"], existing["latest_run_id"])):
                    return {"watch": self._public(existing), "duplicate": True}
            if len(self.state["watches"]) >= MAX_WATCHES:
                raise SourceError("最多同时保留 8 个实时案件", 409)
            case = run["windows_case"]
            investigation = run["collaboration"]["investigation"]
            request = {"mode": run.get("mode", "demo"), "policy": "full",
                **{key: run["execution_limits"][key] for key in ("max_parallel", "max_calls", "budget_cny", "deadline_seconds")}}
            watch = {"id": uuid.uuid4().hex[:16], "root_run_id": rid, "latest_run_id": rid,
                "mode": request["mode"], "status": "active", "enabled": True, "source_ids": ids,
                "created_at": now(), "updated_at": now(), "max_auto_runs": limit, "pending": [], "inflight": None,
                "case_key": case_key, "source_baselines": {s["id"]: s["stats"]["batches"] for s in source_snapshot},
                "source_duplicate_baselines": {s["id"]: {key: s["stats"].get(key, 0) for key in ("duplicate_records", "duplicate_batches")} for s in source_snapshot},
                "incident_id": investigation["incident"]["id"], "host": case["evidence"][0]["content"].get("host"),
                "window_seconds": case.get("context", {}).get("window_seconds", investigation["incident"].get("window_seconds", 300)),
                "request": request, "last_error": None, "latest_result": None,
                "stats": dict.fromkeys(("received_batches", "duplicate_batches", "duplicate_records", "unrelated_batches", "auto_runs", "new_records", "model_calls"), 0),
                "timeline": []}
            self._event(watch, "watch_started", "已开启实时跟踪；仅在新到达日志提供新证据时追加分析与复核。", run_id=rid)
            state = deepcopy(self.state)
            state["watches"][watch["id"]] = watch
            self._save(state)
            return {"watch": self._public(watch), "duplicate": False}

    def control(self, ident, action):
        with self.lock:
            if action not in ("pause", "resume") or ident not in self.state["watches"]:
                raise SourceError("实时案件或控制操作不存在", 404)
            state = deepcopy(self.state)
            watch = state["watches"][ident]
            if action == "resume" and watch["stats"]["auto_runs"] >= watch["max_auto_runs"]:
                raise SourceError("该跟踪已达到自动运行上限，请从最新封存案件开启新跟踪", 409)
            if action == "resume" and watch.get("inflight"):
                if watch["status"] != "attention":
                    raise SourceError("上一轮仍在提交或运行，请等待完成后恢复", 409)
                run = self.app.get_run(watch["inflight"]["run_id"])
                if run and not run.get("finished_at") and run.get("status") != "interrupted":
                    raise SourceError("上一轮仍在运行，请等待完成后恢复", 409)
                # Retire an uncertain attempt; never put its batches back in queue.
                watch["inflight"] = None
            watch.update(enabled=action == "resume", status="active" if action == "resume" else "paused", last_error=None)
            self._event(watch, "watch_resumed" if action == "resume" else "watch_paused",
                "恢复接收后续新证据；此前中断批次不会自动重试。" if action == "resume" else "已暂停新模型任务；当前正在运行的复核继续封存，新日志保留在待处理队列。")
            self._save(state)
            return {"watch": self._public(watch)}

    def start(self):
        if self.worker is None:
            self.worker = threading.Thread(target=self._loop, name="agentguard-live-cases", daemon=True)
            self.worker.start()

    def close(self):
        self.stop.set()
        if self.worker:
            self.worker.join(timeout=5)

    def _loop(self):
        while not self.stop.wait(POLL_SECONDS):
            try:
                self.tick()
            except Exception:
                # Persistence/source failure never discards outbox or reservation.
                continue

    def _accept(self, row):
        with self.lock:
            if self.recovery_notices:
                return False
            state = deepcopy(self.state)
            previous = state["source_watermarks"].get(row["source_id"], 0)
            if row["sequence"] <= previous:
                return True
            targets = [w for w in state["watches"].values() if w["status"] != "exhausted" and row["sequence"] > w.get("source_baselines", {}).get(row["source_id"], 0)
                       and (not w["source_ids"] or row["source_id"] in w["source_ids"])]
            if any(len(w["pending"]) >= MAX_PENDING for w in targets):
                return False
            for watch in targets:
                watch["pending"].append(deepcopy(row))
                watch["stats"]["received_batches"] += 1
                watch["stats"]["duplicate_records"] += row.get("duplicate_records", 0)
                self._event(watch, "batch_received", "新批次已封存，等待同主机案件关联与增量去重。",
                    analysis_id=row["analysis_id"], source_id=row["source_id"], source_name=row["source_name"], new_records=row["new_records"])
            state["source_watermarks"][row["source_id"]] = row["sequence"]
            state["receipts"].append({**deepcopy(row), "watch_ids": [w["id"] for w in targets], "queued_at": now()})
            state["receipts"] = state["receipts"][-128:]
            self._save(state)
            return True

    def _finish(self, watch, run):
        inflight = watch["inflight"]
        calls = run.get("metrics", {}).get("model_calls", 0)
        watch["stats"]["model_calls"] += calls
        success = bool(run.get("finished_at") and run.get("status") in ("completed", "degraded") and run.get("audit", {}).get("valid"))
        watch["latest_result"] = {"run_id": run["id"], "previous_run_id": inflight["source_run_id"],
            "analysis_ids": inflight["analysis_ids"], "new_records": inflight["new_records"], "model_calls": calls,
            "status": run.get("status"), "audit_valid": run.get("audit", {}).get("valid", False), "finished_at": run.get("finished_at")}
        if success:
            watch["latest_run_id"] = run["id"]
            watch["stats"]["new_records"] += inflight["new_records"]
            watch["status"] = "active" if watch["enabled"] else "paused"
            if watch["stats"]["auto_runs"] >= watch["max_auto_runs"]:
                watch.update(status="exhausted", enabled=False)
            self._event(watch, "review_completed", "新增证据已完成分析与交叉复核，结果已封存。", **watch["latest_result"])
        else:
            watch.update(status="attention", enabled=False, last_error="本轮自动复核未正常封存；保留原任务，不自动重复调用模型。")
            self._event(watch, "review_failed", watch["last_error"], **watch["latest_result"])
        watch["inflight"] = None

    def tick(self):
        if not self.tick_lock.acquire(blocking=False):
            return
        try:
            for row in sorted(self.app.sources.committed_windows_batches(), key=lambda r: (r["source_id"], r["sequence"])):
                if self._accept(row):
                    self.app.sources.acknowledge_delivery(row["source_id"], row["sequence"])
            with self.lock:
                identifiers = list(self.state["watches"])
            for ident in identifiers:
                if self.stop.is_set():
                    break
                self._advance(ident)
        finally:
            self.tick_lock.release()

    def _advance(self, ident):
        with self.lock:
            watch = deepcopy(self.state["watches"][ident])
        if watch.get("inflight"):
            run = self.app.get_run(watch["inflight"]["run_id"])
            if run and (run.get("finished_at") or run.get("status") == "interrupted"):
                with self.lock:
                    state = deepcopy(self.state)
                    self._finish(state["watches"][ident], run)
                    self._save(state)
            return
        if not watch["enabled"] or not watch["pending"] or watch["stats"]["auto_runs"] >= watch["max_auto_runs"]:
            return
        # A busy application is backpressure, not a failed model attempt.
        with self.app.lock:
            if self.app.active >= 2:
                return
        rows = watch["pending"][:7]
        ids = [r["analysis_id"] for r in rows]
        from .windows_delta import prepare
        try:
            prepared = prepare(self.app, watch["latest_run_id"], ids)
        except (ValueError, SourceError, KeyError) as exc:
            with self.lock:
                state = deepcopy(self.state)
                current = state["watches"][ident]
                current.update(status="attention", enabled=False, last_error=str(exc)[:300])
                self._event(current, "context_rejected", "新增来源核验或上下文容量检查未通过，未调用模型。", analysis_ids=ids, error=current["last_error"])
                self._save(state)
            return
        with self.lock:
            state = deepcopy(self.state)
            current = state["watches"][ident]
            # Pause may arrive while local preparation runs; never override it.
            if not current["enabled"] or current.get("inflight"):
                return
            current["pending"] = [r for r in current["pending"] if r["analysis_id"] not in ids]
            if not prepared["eligible"]:
                current["stats"]["unrelated_batches"] += len(ids)
                current["latest_result"] = {"status": "skipped", "analysis_ids": ids, "new_records": 0,
                    "model_calls": 0, "reason": prepared.get("reason", "没有新增可关联证据")}
                self._event(current, "context_skipped", "没有新增可关联证据，跳过模型分析与复核。", **current["latest_result"])
                self._save(state)
                return
            reserved_id = uuid.uuid4().hex[:16]
            reservation = {"run_id": reserved_id, "started": False, "source_run_id": current["latest_run_id"], "analysis_ids": ids,
                "new_records": len(prepared["new_evidence_ids"]), "new_record_keys": prepared["new_record_keys"],
                "reservation_key": digest({"watch": ident, "source": current["latest_run_id"], "new": prepared["new_record_keys"]}), "reserved_at": now()}
            current.update(status="processing", inflight=reservation, last_error=None)
            current["stats"]["auto_runs"] += 1
            self._event(current, "delta_reserved", "发现新关联证据，已持久化去重占位，准备增量分析与再次复核。",
                run_id=reserved_id, previous_run_id=current["latest_run_id"], analysis_ids=ids, new_records=reservation["new_records"])
            self._save(state)
            request = {**current["request"], "orchestration": "windows_multi_agent_v1",
                       "delta_source_run_id": current["latest_run_id"], "context_analysis_ids": ids}
        try:
            from .windows_runtime import start
            result = start(self.app, request, run_id=reserved_id)
            if result.get("skipped"):
                raise ValueError("启动前复核未发现新证据；保留占位，不自动重试")
        except Exception as exc:
            with self.lock:
                state = deepcopy(self.state)
                current = state["watches"][ident]
                current.update(status="attention", enabled=False, last_error=str(exc)[:300])
                self._event(current, "start_failed", "自动任务启动未确认；保留去重占位，不重复提交。", run_id=reserved_id, error=current["last_error"])
                self._save(state)
            return
        with self.lock:
            state = deepcopy(self.state)
            state["watches"][ident]["inflight"]["started"] = True
            self._event(state["watches"][ident], "review_started", "已启动新增证据分析与交叉复核。", run_id=reserved_id,
                previous_run_id=request["delta_source_run_id"], analysis_ids=ids, new_records=reservation["new_records"])
            self._save(state)
