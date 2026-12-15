"""Bounded, durable delivery of attributed public Windows captures.

This is a replay of captured events into today's ingestion and agent workers,
not playback of past agent answers and not a connected Windows collector.
Payloads keep capture timestamps. All transport faults here are explicit test
injections; no outage or acknowledgement is attributed to a real machine.
"""
from copy import deepcopy
from datetime import datetime, timezone
import json
import math
import re
import secrets
import threading
import time
import uuid

from .engine import now
from .security import digest
from .sources import SourceError


IDENTIFIER = re.compile(r"[a-f0-9]{16}\Z")
MAX_SESSIONS = 6
MAX_FOLLOWUPS = 6
MAX_TIMELINE = 100
POLL_SECONDS = .5
STATS = ("delivery_attempts", "duplicate_batches", "duplicate_records",
         "simulated_disconnects", "ack_loss_retries", "late_batches")


def _stamp(event):
    value = event.get("TimeCreated")
    if value is None:
        value = event.get("Event", event).get("System", {}).get("TimeCreated")
    if isinstance(value, dict):
        value = value.get("SystemTime", value.get("@SystemTime"))
    return value if isinstance(value, str) else None


def _seconds(value):
    try:
        # Windows records often carry seven or nine fractional digits. Python
        # 3.9's parser accepts six; only this comparison value is narrowed.
        value = re.sub(r"(\.\d{6})\d+(?=Z|[+-]\d{2}:\d{2}$)", r"\1", value)
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.timestamp() if parsed.utcoffset() is not None else None
    except (AttributeError, TypeError, ValueError, OverflowError):
        return None


def _integer(payload, name, default, low, high):
    value = payload.get(name, default)
    if type(value) is not int or not low <= value <= high:
        raise SourceError("%s 须为 %s—%s 的整数" % (name, low, high))
    return value


def _plan(metadata, records, size, maximum, profile, ident):
    count = len(records)
    order = metadata.get("replay_order", list(range(1, count + 1)))
    if (not isinstance(order, list) or len(order) != count
            or any(type(i) is not int for i in order) or set(order) != set(range(1, count + 1))):
        raise SourceError("公开数据集投递顺序未通过完整性检查")
    seed = metadata.get("seed_indices", order[:metadata.get("recommended_seed_count", min(size, count))])
    if (not isinstance(seed, list) or not 1 <= len(seed) <= 80 or len(set(seed)) != len(seed)
            or any(type(i) is not int or i not in order for i in seed)):
        raise SourceError("公开数据集初始事件选择无效")
    remaining = [i for i in (order if profile == "resilience" else range(1, count + 1)) if i not in seed]
    chunks = [seed] + [remaining[i:i + size] for i in range(0, min(len(remaining), maximum * size), size)]
    steps = []
    for index, indices in enumerate(chunks):
        batch_id = "public-%s-%s" % (ident, index)
        steps.append({"kind": "batch", "batch_id": batch_id, "indices": indices,
                      "unique_index": index, "drop_ack": profile == "resilience" and index == 1})
        if profile == "resilience" and index == 0:
            steps.extend([{"kind": "duplicate_batch", "batch_id": batch_id, "indices": indices},
                          {"kind": "duplicate_records", "batch_id": batch_id + "-renamed", "indices": indices}])
        if profile == "resilience" and index == 1 and index < len(chunks) - 1:
            steps.append({"kind": "disconnect", "indices": []})
    return steps, sum(len(s["indices"]) for s in steps if s["kind"] == "batch"), len(chunks)


class PublicStreamManager:
    def __init__(self, app, writer):
        self.app, self.writer = app, writer
        self.path = app.data_dir / "public-streams.json"
        self.lock = threading.RLock()
        self.tick_lock = threading.Lock()
        self.stop = threading.Event()
        self.worker = None
        self.state = {"schema_version": 1, "sessions": {}}
        self.recovery_notices = []
        if self.path.exists():
            try:
                if self.path.stat().st_size > 4 * 1024 * 1024:
                    raise ValueError("oversized state")
                state = json.loads(self.path.read_text(encoding="utf-8"))
                self._validate_state(state)
                self.state = state
                changed = False
                for session in state["sessions"].values():
                    reservation = session.get("seed_reservation")
                    if reservation and not session.get("watch_id"):
                        run = app.get_run(reservation["run_id"])
                        if not run or (not run.get("finished_at") and reservation["run_id"] not in app.active_runners):
                            session.update(status="attention", stage="attention",
                                last_error="初始案件提交或执行曾中断；保留原运行标识，不自动重复可能计费的模型调用。")
                            self._event(session, "recovery_attention", session["last_error"])
                            changed = True
                if changed:
                    self._save(state)
            except (OSError, ValueError, TypeError, KeyError):
                self.state = {"schema_version": 1, "sessions": {}}
                self.recovery_notices = [{"code": "invalid_public_stream_state",
                    "message": "公开日志流状态未能完整读取；已停止投递，原文件保留。"}]

    @staticmethod
    def _validate_state(state):
        if (not isinstance(state, dict) or state.get("schema_version") != 1
                or not isinstance(state.get("sessions"), dict) or len(state["sessions"]) > MAX_SESSIONS):
            raise ValueError("invalid state")
        seen = set()
        for ident, s in state["sessions"].items():
            if (not IDENTIFIER.fullmatch(ident) or not isinstance(s, dict) or s.get("id") != ident
                    or not IDENTIFIER.fullmatch(s.get("source_id", ""))
                    or not isinstance(s.get("source_token"), str) or not 20 <= len(s["source_token"]) <= 200
                    or s.get("dataset_id") in seen or not isinstance(s.get("dataset_id"), str)
                    or s.get("mode") not in ("demo", "api")
                    or s.get("status") not in ("active", "paused", "completed", "attention")
                    or not isinstance(s.get("plan"), list) or not 1 <= len(s["plan"]) <= 10
                    or type(s.get("cursor")) is not int or not 0 <= s["cursor"] <= len(s["plan"])
                    or not isinstance(s.get("metadata"), dict) or digest(s["metadata"]) != s.get("metadata_digest")
                    or not isinstance(s.get("request"), dict) or s["request"].get("mode") != s["mode"]
                    or not isinstance(s.get("timeline"), list) or len(s["timeline"]) > MAX_TIMELINE
                    or any(type(s.get("stats", {}).get(k)) is not int or s["stats"][k] < 0 for k in STATS)):
                raise ValueError("invalid session")
            seen.add(s["dataset_id"])
            for step in s["plan"]:
                if (not isinstance(step, dict) or step.get("kind") not in ("batch", "duplicate_batch", "duplicate_records", "disconnect")
                        or not isinstance(step.get("indices"), list) or len(step["indices"]) > 80
                        or any(type(i) is not int or i < 1 for i in step["indices"])):
                    raise ValueError("invalid delivery plan")
            if (type(s.get("dataset_event_count")) is not int or not 1 <= s["dataset_event_count"] <= 10000
                    or type(s.get("batch_size")) is not int or not 1 <= s["batch_size"] <= 80
                    or type(s.get("max_auto_runs")) is not int or not 1 <= s["max_auto_runs"] <= MAX_FOLLOWUPS
                    or type(s.get("interval_seconds")) is not int or not 1 <= s["interval_seconds"] <= 60
                    or s.get("fault_profile") not in ("ordered", "resilience")
                    or type(s.get("source_ready")) is not bool
                    or s.get("stage") not in ("queued", "seeding", "seed_running", "watching", "delivering", "disconnected", "waiting_review", "completed", "attention")
                    or not isinstance(s.get("next_due"), (int, float)) or not math.isfinite(s["next_due"]) or s["next_due"] < 0
                    or not re.fullmatch(r"[a-f0-9]{64}", s.get("records_digest", ""))):
                raise ValueError("invalid limits or checkpoint")
            expected, total, batches = _plan(s["metadata"], [None] * s["dataset_event_count"],
                s["batch_size"], s["max_auto_runs"], s["fault_profile"], ident)
            acknowledged = [step for step in s["plan"][:s["cursor"]] if step["kind"] == "batch"]
            if (s["plan"] != expected or s.get("total_events") != total or s.get("total_batches") != batches
                    or s.get("sent_batches") != len(acknowledged)
                    or s.get("delivered_events") != sum(len(step["indices"]) for step in acknowledged)):
                raise ValueError("delivery plan or cursor counters changed")
            for key in ("seed_run_id", "watch_id", "latest_run_id", "last_analysis_id", "await_analysis_id"):
                if s.get(key) is not None and not IDENTIFIER.fullmatch(s[key]):
                    raise ValueError("invalid checkpoint reference")
            pending = s.get("pending")
            if pending is not None and (not isinstance(pending, dict) or s["cursor"] >= len(s["plan"])
                    or s["plan"][s["cursor"]]["kind"] == "disconnect"
                    or pending.get("cursor") != s["cursor"] or pending.get("batch_id") != s["plan"][s["cursor"]]["batch_id"]
                    or type(pending.get("attempts")) is not int or pending["attempts"] < 0
                    or type(pending.get("ack_loss_injected")) is not bool):
                raise ValueError("invalid durable pending batch")
            reservation = s.get("seed_reservation")
            if reservation is not None and (not isinstance(reservation, dict)
                    or not IDENTIFIER.fullmatch(reservation.get("run_id", "")) or reservation["run_id"] != s.get("seed_run_id")
                    or type(reservation.get("started")) is not bool):
                raise ValueError("invalid seed reservation")
            if (s.get("seed_run_id") is None) != (reservation is None):
                raise ValueError("missing reservation")
            retired = s.get("retired_seed_runs", [])
            if (not isinstance(retired, list) or len(retired) > 3
                    or any(not isinstance(row, dict) or not IDENTIFIER.fullmatch(row.get("run_id", "")) for row in retired)):
                raise ValueError("invalid failed preparation history")

    def _save(self, state):
        self.writer(self.path, state)
        self.state = state

    @staticmethod
    def _event(session, kind, message, **extra):
        session["updated_at"] = now()
        session["timeline"].append({"timestamp": session["updated_at"], "kind": kind, "message": message, **extra})
        session["timeline"] = session["timeline"][-MAX_TIMELINE:]

    def catalog(self):
        from .public_data import catalog
        return catalog()

    def _public(self, session, watches):
        watch = watches.get(session.get("watch_id"), {})
        result = {k: deepcopy(session.get(k)) for k in ("id", "dataset_id", "title", "provider", "mode", "status", "stage",
            "source_id", "source_ready", "seed_run_id", "watch_id", "latest_run_id", "last_analysis_id", "created_at", "updated_at",
            "fault_profile", "interval_seconds", "batch_size", "max_auto_runs", "last_error", "timeline", "limits",
            "original_event_time", "latest_delivery_time", "waiting_for", "retired_seed_runs")}
        seed_run = self.app.get_run(session.get("seed_run_id")) if session.get("seed_run_id") else None
        result["active_run_id"] = watch.get("active_run_id") or (seed_run["id"] if seed_run and not seed_run.get("finished_at") and seed_run.get("status") != "interrupted" else None)
        result["latest_run_id"] = watch.get("latest_run_id") or result["latest_run_id"] or (seed_run or {}).get("id")
        result["can_resume"] = session["status"] == "paused" or (session["status"] == "attention" and self._safe_seed_retry(session) is not None)
        result["stats"] = deepcopy(session["stats"])
        result["stats"].update(auto_runs=watch.get("stats", {}).get("auto_runs", 0),
            model_calls=(seed_run or {}).get("metrics", {}).get("model_calls", 0) + watch.get("stats", {}).get("model_calls", 0))
        result["progress"] = {"sent_batches": session["sent_batches"], "total_batches": session["total_batches"],
            "delivered_events": session["delivered_events"], "total_events": session["total_events"],
            "pending_events": session["total_events"] - session["delivered_events"],
            "dataset_event_count": session["dataset_event_count"], "remaining_dataset_events": session["dataset_event_count"] - session["total_events"]}
        result["next_delivery_at"] = datetime.fromtimestamp(session["next_due"], timezone.utc).isoformat() if session.get("next_due") else None
        result["provenance"] = deepcopy(session["metadata"])
        result["watch_status"] = watch.get("status")
        result["pending_analysis_ids"] = watch.get("pending_analysis_ids", [])
        result["delivery_scope"] = "公开采集日志按原始时间戳分批重放；当前执行新的分析与复核。传输故障为受控注入，不代表实际 Windows 主机在线。"
        return result

    def list(self):
        watches = {w["id"]: w for w in self.app.live_cases.list()["watches"]}
        with self.lock:
            return {"datasets": self.catalog()["datasets"],
                "sessions": [self._public(s, watches) for s in self.state["sessions"].values()],
                "recovery_notices": deepcopy(self.recovery_notices),
                "limits": {"max_sessions": MAX_SESSIONS, "max_auto_runs": MAX_FOLLOWUPS, "max_batches": MAX_FOLLOWUPS + 1,
                    "batch_size_min": 1, "batch_size_max": 80, "interval_seconds_min": 1, "interval_seconds_max": 60,
                    "fault_profiles": ["ordered", "resilience"], "default_mode": "demo",
                    "note": "每数据集仅保留一个会话；最多初始批次加 6 个后续批次。等待上一轮消费后继续，不无限调用模型。"}}

    def get(self, ident):
        for row in self.list()["sessions"]:
            if row["id"] == ident:
                return row
        raise SourceError("公开日志流不存在", 404)

    def create(self, payload):
        allowed = {"dataset_id", "mode", "interval_seconds", "batch_size", "fault_profile", "max_auto_runs",
                   "max_calls", "max_parallel", "budget_cny", "deadline_seconds", "hayabusa_mode"}
        if not isinstance(payload, dict) or set(payload) - allowed:
            raise SourceError("公开日志流参数包含不支持的字段")
        if not isinstance(payload.get("dataset_id"), str) or not 1 <= len(payload["dataset_id"]) <= 100:
            raise SourceError("需要有效的公开数据集标识")
        from .public_data import load_dataset
        dataset = load_dataset(payload.get("dataset_id"))
        metadata, records = dataset["metadata"], dataset["records"]
        mode, profile = payload.get("mode", "demo"), payload.get("fault_profile", "resilience")
        if mode not in ("demo", "api") or profile not in ("ordered", "resilience"):
            raise SourceError("请选择 demo/api 模式及 ordered/resilience 投递方案")
        if payload.get("hayabusa_mode", "auto") not in ("auto", "skip"):
            raise SourceError("公开日志流支持 auto/skip 两种 Hayabusa 策略")
        interval = _integer(payload, "interval_seconds", 3, 1, 60)
        size = _integer(payload, "batch_size", metadata.get("recommended_batch_size", 20), 1, 80)
        maximum = _integer(payload, "max_auto_runs", 6, 1, MAX_FOLLOWUPS)
        request = {"mode": mode, "policy": "full", "hayabusa_mode": payload.get("hayabusa_mode", "auto"),
            "max_calls": _integer(payload, "max_calls", 12, 3, 16),
            "max_parallel": _integer(payload, "max_parallel", 3, 1, 3),
            "deadline_seconds": _integer(payload, "deadline_seconds", 180, 30, 180)}
        budget = payload.get("budget_cny", .5 if mode == "api" else 0.)
        if isinstance(budget, bool) or not isinstance(budget, (int, float)) or not math.isfinite(budget) or not 0 <= budget <= 5 or mode == "api" and budget <= 0:
            raise SourceError("每轮 API 预算须大于 0 且不超过 5 元")
        request["budget_cny"] = float(budget) if mode == "api" else 0.
        if not records:
            raise SourceError("公开数据集没有可投递事件")
        with self.lock:
            if self.recovery_notices:
                raise SourceError("请先恢复公开日志流状态；未覆盖原文件", 409)
            for session in self.state["sessions"].values():
                if session["dataset_id"] == payload["dataset_id"]:
                    return {"session": self.get(session["id"]), "duplicate": True}
            if len(self.state["sessions"]) >= MAX_SESSIONS:
                raise SourceError("最多保留 6 个公开日志流会话", 409)
            ident = uuid.uuid4().hex[:16]
            plan, total, batches = _plan(metadata, records, size, maximum, profile, ident)
            session = {"id": ident, "dataset_id": payload["dataset_id"], "title": metadata.get("title", payload["dataset_id"]),
                "provider": metadata.get("provider"), "metadata": deepcopy(metadata), "metadata_digest": digest(metadata),
                "records_digest": digest(records), "dataset_event_count": len(records), "mode": mode,
                "source_id": uuid.uuid4().hex[:16], "source_token": secrets.token_urlsafe(32), "source_ready": False,
                "status": "active", "stage": "queued", "fault_profile": profile, "interval_seconds": interval,
                "batch_size": size, "max_auto_runs": maximum, "created_at": now(), "updated_at": now(),
                "plan": plan, "cursor": 0, "pending": None, "seed_reservation": None, "seed_run_id": None,
                "watch_id": None, "latest_run_id": None, "last_analysis_id": None, "await_analysis_id": None,
                "request": request, "total_events": total, "total_batches": batches, "sent_batches": 0, "delivered_events": 0,
                "stats": dict.fromkeys(STATS, 0), "timeline": [], "last_error": None, "next_due": 0,
                "waiting_for": None, "retired_seed_runs": [],
                "limits": {"max_auto_runs": maximum, "max_batches": batches, "per_run": deepcopy(request),
                    "max_planned_model_calls": request["max_calls"] * batches,
                    "maximum_reserved_cny": request["budget_cny"] * batches,
                    "note": "API 调用同时受现有累计费用总额限制；每次投递等待上一轮复核结束。"}}
            self._event(session, "created", "已创建公开日志流；原始事件时间不变，按实际到达批次启动新的案件分析。")
            if total < len(records):
                self._event(session, "bounded_selection", "本轮选择 %s/%s 条事件，受案件最多 7 个来源批次限制；其余事件未投递。" % (total, len(records)))
            state = deepcopy(self.state)
            state["sessions"][ident] = session
            self._save(state)
        return {"session": self.get(ident), "duplicate": False}

    def control(self, ident, action):
        with self.lock:
            if action not in ("pause", "resume") or ident not in self.state["sessions"]:
                raise SourceError("公开日志流或操作不存在", 404)
            state = deepcopy(self.state)
            session = state["sessions"][ident]
            if session["status"] == "completed":
                raise SourceError("该数据集会话已经完成，不会重复建立案件或调用模型", 409)
            if session["status"] == "attention":
                proof = self._safe_seed_retry(session) if action == "resume" else None
                if proof is None:
                    raise SourceError("该会话存在未确认的案件或完整性问题；保留原任务，不允许自动重发", 409)
                session.setdefault("retired_seed_runs", []).append(proof)
                session.update(seed_run_id=None, seed_reservation=None, latest_run_id=None,
                               stage="seeding", last_error=None, waiting_for=None)
                self._event(session, "seed_preparation_retry", "已核验失败准备任务没有模型事件、HTTP 尝试或未结算费用；保留旧任务，由本次明确恢复建立新的初始案件。",
                            previous_run_id=proof["run_id"])
            session["status"] = "paused" if action == "pause" else "active"
            self._event(session, action, "暂停后保留待发送批次与当前复核任务。" if action == "pause" else "从已保存的批次断点恢复投递。")
            self._save(state)
        return {"session": self.get(ident)}

    def start(self):
        if self.worker is None:
            self.worker = threading.Thread(target=self._loop, name="agentguard-public-streams", daemon=True)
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
                # Durable pending payload/reservations survive storage errors.
                continue

    def tick(self):
        if not self.tick_lock.acquire(blocking=False):
            return
        try:
            with self.lock:
                ids = list(self.state["sessions"])
            for ident in ids:
                if self.stop.is_set():
                    break
                self._advance(ident)
        finally:
            self.tick_lock.release()

    def _change(self, ident, update):
        with self.lock:
            state = deepcopy(self.state)
            update(state["sessions"][ident])
            self._save(state)

    def _attention(self, ident, message):
        def update(s):
            s.update(status="attention", stage="attention", last_error=message)
            self._event(s, "attention", message)
        self._change(ident, update)

    def _safe_seed_retry(self, session):
        """A failed preparation is retryable only with affirmative zero-call proof.

        This is used solely by the explicit resume operation. Missing ledgers,
        any request reservation, unsettled costs or interrupted work fail closed.
        """
        rid = session.get("seed_run_id")
        if not rid or session.get("watch_id") or len(session.get("retired_seed_runs", [])) >= 3:
            return None
        run = self.app.get_run(rid)
        if (not run or run.get("status") != "failed" or not run.get("finished_at")
                or rid in self.app.active_runners or run.get("mode") != session["mode"]
                or run.get("events") != [] or run.get("metrics", {}).get("model_calls") != 0
                or run.get("preparation", {}).get("status") != "failed"):
            return None
        proof = {"run_id": rid, "run_digest": digest(run), "model_calls": 0, "verified_at": now(), "mode": session["mode"]}
        if session["mode"] == "demo":
            return {**proof, "budget_verification": "offline_demo_no_model_events"}
        path = self.app.integrations.budget_path.parent / "runtime-budgets" / (rid + ".json")
        try:
            if path.stat().st_size > 256 * 1024:
                return None
            budget = json.loads(path.read_text(encoding="utf-8"))
            summary = budget.get("summary", {})
            with self.app.integrations.lock:
                ledger = deepcopy(self.app.integrations.ledger.get("jobs", {}).get(rid))
            if (budget.get("schema_version") != 2 or budget.get("run_id") != rid or budget.get("calls") != []
                    or summary.get("model_calls") != 0 or summary.get("reservations") != 0
                    or summary.get("estimated_cny") != 0 or summary.get("reserved_unknown_cny") != 0
                    or summary.get("usage_complete") is not True or not ledger
                    or ledger.get("state") != "settled" or ledger.get("kind") != "multi_agent"
                    or ledger.get("estimated_cny") != 0 or ledger.get("reserved_unknown_cny") != 0):
                return None
            return {**proof, "budget_verification": "settled_zero_reservations_zero_http", "runtime_budget_digest": digest(budget), "ledger_digest": digest(ledger)}
        except (OSError, ValueError, TypeError, AttributeError):
            return None

    def _load(self, ident, session):
        from .public_data import load_dataset
        try:
            dataset = load_dataset(session["dataset_id"])
            if digest(dataset["metadata"]) != session["metadata_digest"] or digest(dataset["records"]) != session["records_digest"]:
                raise ValueError("dataset changed")
            return dataset
        except (ValueError, OSError, KeyError):
            self._attention(ident, "公开数据或来源摘要发生变化；原批次保留，停止投递，未调用模型。")
            return None

    def _advance(self, ident):
        with self.lock:
            session = deepcopy(self.state["sessions"][ident])
        if session["status"] != "active":
            return
        if not session["source_ready"]:
            if self._load(ident, session) is None:
                return
            try:
                self.app.sources.create_public({"name": "公开日志 · " + session["title"][:65], "kind": "http", "format": "windows_event"},
                    session["metadata"], source_id=session["source_id"], token=session["source_token"])
            except (SourceError, ValueError):
                self._attention(ident, "公开日志源未能建立；源标识及令牌已预留，未重复创建或调用模型。")
                return
            self._change(ident, lambda s: s.update(source_ready=True, stage="seeding"))
            return
        if session.get("seed_run_id") and not session.get("watch_id"):
            self._seed(ident, session)
            return
        if session["sent_batches"] and not session.get("seed_run_id"):
            self._reserve_seed(ident, session)
            return
        if session.get("watch_id"):
            watches = {w["id"]: w for w in self.app.live_cases.list()["watches"]}
            watch = watches.get(session["watch_id"])
            if not watch or watch["status"] == "attention":
                reason = (watch or {}).get("last_error") or "实时案件跟踪不存在"
                self._attention(ident, "自动复核已暂停，未发送事件仍保留：" + str(reason)[:300])
                return
            awaited = session.get("await_analysis_id")
            if awaited:
                consumed = awaited in (watch.get("latest_result") or {}).get("analysis_ids", [])
                if not consumed or watch.get("reserved_run_id") or watch.get("pending_analysis_ids"):
                    return
                def consumed_update(s):
                    s.update(await_analysis_id=None, latest_run_id=watch["latest_run_id"], stage="watching")
                    self._event(s, "review_consumed", "当前新批次已完成关联与复核检查；继续下一批。",
                                analysis_id=awaited, run_id=watch["latest_run_id"], result_status=(watch.get("latest_result") or {}).get("status"))
                self._change(ident, consumed_update)
                return
            if watch.get("reserved_run_id") or watch.get("pending_analysis_ids") or watch["status"] == "paused":
                return
        if session["cursor"] >= len(session["plan"]):
            def finish(s):
                s.update(status="completed", stage="completed", next_due=0)
                self._event(s, "completed", "本轮公开日志已投递完毕；关联、补证与复核结果可打开当前案件核验。")
            self._change(ident, finish)
            return
        if time.time() < session["next_due"]:
            return
        step = session["plan"][session["cursor"]]
        if step["kind"] == "disconnect":
            def disconnected(s):
                s["cursor"] += 1
                s["stats"]["simulated_disconnects"] += 1
                s.update(stage="disconnected", next_due=time.time() + 2 * s["interval_seconds"])
                self._event(s, "simulated_disconnect", "受控暂停传输两个投递间隔；后续批次保存在持久队列，恢复后继续。")
            self._change(ident, disconnected)
            return
        dataset = self._load(ident, session)
        if dataset is not None:
            self._deliver(ident, session, step, dataset["records"])

    def _reserve_seed(self, ident, session):
        with self.app.lock:
            if self.app.active >= 2:
                return
            preparing = any(run and run.get("orchestration") == "windows_multi_agent_v1"
                and run.get("preparation", {}).get("status") != "completed"
                and not run.get("finished_at") for run in (self.app.get_run(rid) for rid in self.app.active_runners))
        with self.app.integrations.lock:
            engine_busy = bool(self.app.integrations.active)
        if session["request"].get("hayabusa_mode", "auto") == "auto" and (preparing or engine_busy):
            if session.get("waiting_for") != "hayabusa":
                def queued(s):
                    s["waiting_for"] = "hayabusa"
                    self._event(s, "hayabusa_queued", "Hayabusa 正由其他案件准备任务使用；初始案件留在队列，尚未预留模型任务或费用。")
                self._change(ident, queued)
            return
        rid = uuid.uuid4().hex[:16]
        def reserve(s):
            s.update(seed_run_id=rid, stage="seed_running", waiting_for=None,
                     seed_reservation={"run_id": rid, "started": False, "reserved_at": now()})
            self._event(s, "seed_reserved", "初始批次已独立封存；正在创建案件、分配 Agent 并进行首次交叉复核。", run_id=rid)
        self._change(ident, reserve)
        try:
            from .windows_runtime import start
            start(self.app, {**session["request"], "orchestration": "windows_multi_agent_v1", "analysis_id": session["last_analysis_id"],
                "adaptive": True, "context_scope": "incident"}, run_id=rid)
        except Exception:
            self._attention(ident, "初始案件提交未确认；已保留固定运行标识，不自动重复模型请求。")
            return
        self._change(ident, lambda s: s["seed_reservation"].update(started=True))

    def _seed(self, ident, session):
        run = self.app.get_run(session["seed_run_id"])
        if not run or run.get("status") == "interrupted":
            self._attention(ident, "初始案件运行中断或未确认；不重新提交可能已经计费的请求。")
            return
        if not run.get("finished_at"):
            return
        try:
            result = self.app.live_cases.create({"run_id": run["id"], "source_ids": [session["source_id"]], "max_auto_runs": session["max_auto_runs"]})
        except (ValueError, SourceError):
            self._attention(ident, "初始案件未能通过封存核验或实时跟踪容量不足；后续批次尚未发送。")
            return
        def update(s):
            s.update(watch_id=result["watch"]["id"], latest_run_id=run["id"], stage="watching", next_due=time.time() + s["interval_seconds"])
            self._event(s, "watch_started", "初始案件已封存；仅跟踪本会话的新到达日志，未来批次尚未提供给 Agent。", run_id=run["id"], watch_id=result["watch"]["id"])
        self._change(ident, update)

    def _deliver(self, ident, session, step, records):
        rows = [records[i - 1] for i in step["indices"]]
        if not session.get("pending"):
            self._change(ident, lambda s: s.update(pending={"cursor": s["cursor"], "batch_id": step["batch_id"],
                "attempts": 0, "ack_loss_injected": False}, stage="delivering"))
        with self.lock:
            pending = deepcopy(self.state["sessions"][ident]["pending"])
        drop = step.get("drop_ack") and not pending["ack_loss_injected"]
        def attempted(s):
            s["pending"]["attempts"] += 1
            s["stats"]["delivery_attempts"] += 1
            if drop:
                s["pending"]["ack_loss_injected"] = True
            elif step.get("drop_ack"):
                s["stats"]["ack_loss_retries"] += 1
        self._change(ident, attempted)
        try:
            receipt = self.app.sources.ingest_public(session["source_id"], session["source_token"],
                {"batch_id": step["batch_id"], "events": [row["event"] for row in rows]},
                [row["origin"] for row in rows], session["metadata"])
        except (OSError, ValueError) as exc:
            if not isinstance(exc, (OSError, SourceError)):
                self._attention(ident, "公开日志原始内容未通过处理核验；保持原批次，不自动重复提交。")
                return
            paused = (isinstance(exc, SourceError) and exc.status == 409
                      and not self.app.sources.get(session["source_id"])["enabled"])
            if isinstance(exc, SourceError) and exc.status not in (503, 507) and not paused:
                self._attention(ident, "公开日志投递认证或输入核验失败；队列与原始来源已保留。")
                return
            def retry(s):
                s.update(stage="disconnected", next_due=time.time() + s["interval_seconds"],
                         last_error="投递未确认；保持相同批次标识，稍后从持久队列重试。")
                self._event(s, "delivery_retry", s["last_error"])
            self._change(ident, retry)
            return
        if drop:
            def lost(s):
                s.update(next_due=time.time() + s["interval_seconds"], stage="delivering")
                self._event(s, "simulated_ack_loss", "受控丢弃已接收批次的确认；保留原 batch_id 重试，以核验不重复分析或调用模型。", analysis_id=receipt.get("analysis_id"))
            self._change(ident, lost)
            return
        def acknowledged(s):
            s["cursor"] += 1
            s.update(pending=None, last_error=None, next_due=time.time() + s["interval_seconds"], latest_delivery_time=now())
            s["stats"]["duplicate_batches"] += int(bool(receipt.get("duplicate")))
            s["stats"]["duplicate_records"] += receipt.get("duplicate_records", 0) if not receipt.get("duplicate") else 0
            if step["kind"] == "batch":
                s["sent_batches"] += 1
                s["delivered_events"] += len(rows)
                timestamps = [_stamp(row["event"]) for row in rows]
                stamps = [_seconds(value) for value in timestamps]
                previous = s.get("highest_original_stamp")
                if previous is not None and any(value is not None and value < previous for value in stamps):
                    s["stats"]["late_batches"] += 1
                s["highest_original_stamp"] = max([value for value in stamps + [previous] if value is not None], default=None)
                s["original_event_time"] = next((value for value in reversed(timestamps) if value), None)
                s["last_analysis_id"] = receipt.get("analysis_id") or s["last_analysis_id"]
                if s.get("watch_id") and receipt.get("analysis_id"):
                    s.update(await_analysis_id=receipt["analysis_id"], stage="waiting_review")
                else:
                    s["stage"] = "seeding" if not s.get("watch_id") else "watching"
            else:
                s["stage"] = "watching"
            self._event(s, step["kind"], "批次已确认接收；保留原始日志来源与时间。" if step["kind"] == "batch" else "重复投递已完成；由接入层去重，不建立新分析批次。",
                batch_id=step["batch_id"], analysis_id=receipt.get("analysis_id"), received=len(rows),
                new_records=receipt.get("new_records", 0), duplicate=bool(receipt.get("duplicate")), duplicate_records=receipt.get("duplicate_records", 0))
        self._change(ident, acknowledged)
