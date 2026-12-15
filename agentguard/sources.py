"""Persistent local ingestion with explicit limits and caller-owned source tokens.

Successful acknowledgement follows analysis and atomic state persistence. HTTP
batch IDs are idempotent within the retained 512 receipts. File cursors advance
only after processing. This is bounded at-least-once delivery, not a distributed
exactly-once guarantee. No ingestion operation invokes a model.
"""
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
import re
import secrets
import threading
import uuid

from .batch import AnalysisRunner
from .collectors import read_batch, initial_cursor, CollectorError
from .security import digest

MAX_SOURCES = 16
MAX_RETAINED = 1000
MAX_BUFFER_BYTES = 512 * 1024
POLL_SECONDS = 2
MAX_EVENT_FINGERPRINTS = 10000
MAX_DELIVERY_OUTBOX = 512


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class SourceError(ValueError):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


class SourceManager:
    def __init__(self, directory, writer, analysis_sink):
        self.directory = Path(directory).resolve()
        self.writer, self.analysis_sink = writer, analysis_sink
        self.lock = threading.RLock()
        self.stop = threading.Event()
        self.worker = None
        self.states = {}
        self.recovery_notices = []
        folder = self.directory / "sources"
        if folder.exists():
            for file in sorted(folder.glob("*.json"))[:MAX_SOURCES]:
                try:
                    if file.stat().st_size > 8 * 1024 * 1024:
                        continue
                    source = json.loads(file.read_text(encoding="utf-8"))
                    if not self._valid_state(source) or source["id"] != file.stem:
                        raise ValueError("incomplete source state")
                    source.setdefault("event_fingerprints", [])
                    source.setdefault("delivery_outbox", [])
                    source["stats"].setdefault("duplicate_records", 0)
                    self.states[source["id"]] = source
                except (OSError, ValueError, TypeError):
                    self.recovery_notices.append({"code": "invalid_source_state", "file": file.name,
                                                  "message": "日志源状态损坏或不完整，未自动启动；原文件已保留，其他来源继续运行。"})
                    continue

    @staticmethod
    def _valid_state(source):
        if not isinstance(source, dict) or not isinstance(source.get("id"), str) or not re.fullmatch(r"[a-f0-9]{16}", source["id"]):
            return False
        if (source.get("kind") not in ("file", "http") or source.get("format") not in ("windows_event", "syslog", "jsonl")
                or source.get("status") not in ("active", "paused", "error") or type(source.get("enabled")) is not bool
                or not isinstance(source.get("name"), str) or not isinstance(source.get("created_at"), str)):
            return False
        if source["kind"] == "http" and (not isinstance(source.get("token_hash"), str) or not re.fullmatch(r"[a-f0-9]{64}", source["token_hash"])):
            return False
        if source["kind"] == "file" and (not isinstance(source.get("path"), str) or not Path(source["path"]).is_absolute() or not isinstance(source.get("cursor"), dict)):
            return False
        for key, low, high in (("sequence", 0, 2 ** 63), ("window_seconds", 1, 86400), ("threshold", 2, 1000)):
            if type(source.get(key)) is not int or not low <= source[key] <= high:
                return False
        for key, bound in (("ring", 1000), ("alerts", 200), ("recent_batches", 30), ("notices", 100), ("alert_fingerprints", 10000)):
            if not isinstance(source.get(key), list) or len(source[key]) > bound:
                return False
        for row in source["ring"]:
            if not isinstance(row, dict) or any(not isinstance(row.get(k), str) for k in ("raw", "origin_id", "received_at")):
                return False
        for key in ("stats", "buffer", "receipts"):
            if not isinstance(source.get(key), dict):
                return False
        for key in ("received_lines", "parsed_records", "unsupported_records", "alerts", "batches", "duplicate_batches", "rotations", "alerts_evicted"):
            if type(source["stats"].get(key)) is not int or source["stats"][key] < 0:
                return False
        if type(source["stats"].get("duplicate_records", 0)) is not int or source["stats"].get("duplicate_records", 0) < 0:
            return False
        if any(type(source["buffer"].get(k)) is not int or source["buffer"][k] < 0 for k in ("records", "bytes", "dropped_records")):
            return False
        if len(source["receipts"]) > 512 or any(not isinstance(r, dict) or not isinstance(r.get("body_sha256"), str) for r in source["receipts"].values()):
            return False
        if (not isinstance(source.get("event_fingerprints", []), list)
                or len(source.get("event_fingerprints", [])) > MAX_EVENT_FINGERPRINTS
                or any(not isinstance(v, str) or not re.fullmatch(r"[a-f0-9]{64}", v) for v in source.get("event_fingerprints", []))
                or not isinstance(source.get("delivery_outbox", []), list)
                or len(source.get("delivery_outbox", [])) > MAX_DELIVERY_OUTBOX):
            return False
        for row in source.get("delivery_outbox", []):
            if (not isinstance(row, dict) or not isinstance(row.get("analysis_id"), str)
                    or not re.fullmatch(r"[a-f0-9]{16}", row["analysis_id"])
                    or type(row.get("sequence")) is not int or not 1 <= row["sequence"] <= source["stats"]["batches"]
                    or row.get("source_id") != source["id"] or not isinstance(row.get("source_name"), str)
                    or type(row.get("new_records")) is not int or not 1 <= row["new_records"] <= MAX_RETAINED
                    or not isinstance(row.get("committed_at"), str)):
                return False
        # Optional collector telemetry is persisted separately from event data.
        # Corrupt telemetry must not be reinterpreted as a healthy Windows host.
        if "collector" in source or "collector_sessions" in source:
            from .windows_deployment import valid_collector_state
            if not valid_collector_state(source):
                return False
        if source.get("input_kind") == "public_replay":
            metadata = source.get("public_dataset")
            if (source["kind"] != "http" or source["format"] != "windows_event" or not isinstance(metadata, dict)
                    or not isinstance(metadata.get("id"), str) or not isinstance(metadata.get("provider"), str)
                    or not re.fullmatch(r"[a-f0-9]{64}", str(metadata.get("manifest_sha256", "")))):
                return False
        elif source.get("input_kind") not in (None, "native"):
            return False
        return all(isinstance(row, dict) for key in ("alerts", "recent_batches", "notices") for row in source[key])

    def _commit(self, source):
        self.writer(self.directory / "sources" / (source["id"] + ".json"), source)
        self.states[source["id"]] = source

    def start(self):
        if self.worker is not None:
            return
        self.worker = threading.Thread(target=self._loop, daemon=True, name="agentguard-log-collector")
        self.worker.start()

    def close(self):
        self.stop.set()
        if self.worker:
            self.worker.join(timeout=5)

    def _loop(self):
        while not self.stop.wait(POLL_SECONDS):
            with self.lock:
                ids = [s["id"] for s in self.states.values() if s["kind"] == "file" and s.get("enabled")]
            for identifier in ids:
                if self.stop.is_set():
                    break
                try:
                    self.poll(identifier)
                except Exception:
                    # The source retains its error and old cursor. Keep unrelated
                    # sources running; no unbounded retry loop or silent advance.
                    continue

    def _get(self, identifier):
        if identifier not in self.states:
            raise SourceError("日志源不存在", 404)
        return self.states[identifier]

    def _public(self, source, detail=False):
        from .windows_deployment import public_collector
        keys = ("id", "name", "kind", "format", "status", "created_at", "last_received_at", "last_poll_at",
                "stats", "last_error", "last_analysis_id", "cursor", "buffer", "path", "window_seconds", "threshold")
        result = {k: deepcopy(source.get(k)) for k in keys}
        result["input_kind"] = source.get("input_kind", "native")
        if source.get("input_kind") == "public_replay":
            result["public_dataset"] = deepcopy(source["public_dataset"])
        result["ingest_path"] = "/api/sources/" + source["id"] + "/ingest" if source["kind"] == "http" else None
        result["collector"] = public_collector(source)
        result["heartbeat_path"] = "/api/sources/" + source["id"] + "/heartbeat" if source["kind"] == "http" else None
        if detail:
            for key in ("notices", "recent_batches", "alerts"):
                result[key] = deepcopy(source[key])
            result["recent_events"] = deepcopy(source["ring"][-50:])
            result["limits"] = {"retained_events": MAX_RETAINED, "retained_bytes": MAX_BUFFER_BYTES,
                                "idempotency_receipts": 512, "alerts": 200,
                                "event_fingerprint_cache": MAX_EVENT_FINGERPRINTS, "delivery_outbox": MAX_DELIVERY_OUTBOX,
                                "analysis_store_bytes": 1024 * 1024 * 1024,
                                "note": "显示最近窗口；超限累计统计。分析存储达 1 GiB 后拒绝新批次，需导出归档；不自动删除原有证据。"}
        return result

    def list(self):
        with self.lock:
            return {"sources": [self._public(s) for s in sorted(self.states.values(), key=lambda s: s["created_at"], reverse=True)],
                    "recovery_notices": deepcopy(self.recovery_notices),
                    "limits": {"max_sources": MAX_SOURCES, "retained_events": MAX_RETAINED, "poll_seconds": POLL_SECONDS}}

    def get(self, identifier):
        with self.lock:
            return self._public(self._get(identifier), True)

    def create(self, data, *, _source_id=None, _token=None, _public_dataset=None):
        allowed = {"name", "kind", "format", "path", "start_position", "window_seconds", "threshold"}
        if not isinstance(data, dict) or set(data) - allowed:
            raise SourceError("日志源配置包含不支持的字段")
        name, kind, format = data.get("name"), data.get("kind"), data.get("format", "windows_event")
        if not isinstance(name, str) or not 1 <= len(name.strip()) <= 80 or any(ord(c) < 32 for c in name):
            raise SourceError("日志源名称需为 1—80 个无控制字符的字符")
        if kind not in ("file", "http") or format not in ("windows_event", "syslog", "jsonl"):
            raise SourceError("请选择文件或 HTTP 接入，并指定受支持的逐行格式")
        if kind == "http" and format != "windows_event":
            raise SourceError("当前 HTTP 收集器接收原生 Windows 事件对象")
        window, threshold = data.get("window_seconds", 300), data.get("threshold", 5)
        if type(window) is not int or not 1 <= window <= 86400 or type(threshold) is not int or not 2 <= threshold <= 1000:
            raise SourceError("时间窗或阈值超出范围")
        with self.lock:
            if len(self.states) >= MAX_SOURCES:
                raise SourceError("最多配置 %s 个日志源" % MAX_SOURCES, 409)
            identifier, token = _source_id or uuid.uuid4().hex[:16], _token or secrets.token_urlsafe(32)
            if (not isinstance(identifier, str) or not re.fullmatch(r"[a-f0-9]{16}", identifier)
                    or not isinstance(token, str) or not 20 <= len(token) <= 200 or identifier in self.states):
                raise SourceError("内部预留日志源标识或令牌无效", 409)
            source = {"id": identifier, "name": name.strip(), "kind": kind, "format": format, "status": "active", "enabled": True,
                      "created_at": now(), "last_received_at": None, "last_poll_at": None, "last_analysis_id": None,
                      "window_seconds": window, "threshold": threshold, "path": None, "cursor": None,
                      "token_hash": hashlib.sha256(token.encode()).hexdigest() if kind == "http" else None,
                      "stats": dict.fromkeys(("received_lines", "blank_lines", "parsed_records", "unsupported_records", "alerts", "batches", "duplicate_batches", "rotations", "alerts_evicted"), 0),
                      "last_error": None, "ring": [], "sequence": 0, "receipts": {}, "alert_fingerprints": [],
                      "event_fingerprints": [], "delivery_outbox": [],
                      "buffer": {"records": 0, "bytes": 0, "dropped_records": 0}, "notices": [], "alerts": [], "recent_batches": []}
            if _public_dataset is not None:
                source.update(input_kind="public_replay", public_dataset=deepcopy(_public_dataset))
            if kind == "file":
                path = data.get("path")
                source["cursor"] = initial_cursor(path, data.get("start_position", "end"), forbidden_roots=(self.directory,))
                source["path"] = str(Path(path))
            elif data.get("path"):
                raise SourceError("HTTP 接入不接受本地路径")
            self._commit(source)
            result = {"source": self._public(source, True), "ingest_path": "/api/sources/" + identifier + "/ingest"}
            if kind == "http":
                result["ingest_token"] = token
            return result

    @staticmethod
    def _public_metadata(metadata):
        from .public_data import catalog
        if not isinstance(metadata, dict):
            raise SourceError("公开日志来源信息无效")
        current = next((row for row in catalog()["datasets"] if row["id"] == metadata.get("id")), None)
        if current is None:
            from .paired_data import catalog as paired_catalog
            current = next((row for row in paired_catalog()["datasets"] if row['id'] == metadata.get('id')), None)
        if current is None or current != metadata:
            raise SourceError("公开日志来源与固定数据目录不一致", 409)
        return deepcopy(current)

    def create_public(self, data, metadata, *, source_id=None, token=None):
        """Internal reserved identity; replay restart cannot allocate another source."""
        metadata = self._public_metadata(metadata)
        if data.get("kind") != "http" or data.get("format", "windows_event") != "windows_event":
            raise SourceError("公开日志流需要专用 Windows HTTP 来源")
        with self.lock:
            if source_id in self.states:
                existing = self.states[source_id]
                if (not self.authenticate(source_id, token) or existing.get("input_kind") != "public_replay"
                        or existing.get("public_dataset") != metadata):
                    raise SourceError("预留日志源与公开数据会话不一致", 409)
                return {"source": self._public(existing, True), "ingest_path": "/api/sources/" + source_id + "/ingest", "ingest_token": token}
            return self.create(data, _source_id=source_id, _token=token, _public_dataset=metadata)

    def ingest_public(self, identifier, token, payload, origins, metadata):
        """Validate pinned original records before committing their delivery proof."""
        from .public_data import load_dataset
        metadata = self._public_metadata(metadata)
        if metadata.get('paired_capture'):
            from .paired_data import load_dataset as paired_dataset
            paired = paired_dataset(metadata['id'])
            loaded = {'metadata':paired['metadata'], 'records':paired['windows']}
        else:
            loaded = load_dataset(metadata["id"])
        if loaded["metadata"] != metadata:
            raise SourceError("公开数据版本在读取期间变化", 409)
        if (not isinstance(payload, dict) or not isinstance(payload.get("events"), list)
                or not isinstance(origins, list) or len(origins) != len(payload["events"])):
            raise SourceError("公开日志与来源定位数量不一致")
        allowed = {digest(row["origin"]): row for row in loaded["records"]}
        for event, origin in zip(payload["events"], origins):
            original = allowed.get(digest(origin))
            if not original or original["origin"] != origin or original["event"] != event:
                raise SourceError("公开日志内容或原始来源定位未通过复算", 409)
        with self.lock:
            source = self._get(identifier)
            if source.get("input_kind") != "public_replay" or source.get("public_dataset") != metadata:
                raise SourceError("此来源未绑定该公开数据", 409)
            return self.ingest(identifier, token, payload, _origins=origins)

    def control(self, identifier, action):
        with self.lock:
            source = deepcopy(self._get(identifier))
            if action not in ("pause", "resume", "rotate-token"):
                raise SourceError("不支持的日志源操作")
            result = {}
            if action == "rotate-token":
                if source["kind"] != "http":
                    raise SourceError("只有 HTTP 源有接入令牌")
                token = secrets.token_urlsafe(32)
                source["token_hash"] = hashlib.sha256(token.encode()).hexdigest()
                result["ingest_token"] = token
            else:
                source["enabled"] = action == "resume"
                source["status"] = "active" if source["enabled"] else "paused"
            self._commit(source)
            result["source"] = self._public(source, True)
            return result

    def authenticate(self, identifier, token):
        with self.lock:
            source = self.states.get(identifier)
            return (source is not None and source["kind"] == "http" and isinstance(token, str) and 20 <= len(token) <= 200
                    and hmac.compare_digest(source["token_hash"], hashlib.sha256(token.encode()).hexdigest()))

    def _notice(self, source, notices):
        for notice in notices:
            source["notices"].append({"timestamp": now(), **notice})
            if "rotat" in str(notice.get("code", "")).lower() or "trunc" in str(notice.get("code", "")).lower():
                source["stats"]["rotations"] += 1
        source["notices"] = source["notices"][-100:]

    def heartbeat(self, identifier, token, payload):
        """Authenticated health only: no analysis, delivery outbox or model call.

        Heartbeats have their own replay receipts; a retry cannot refresh online
        status. Reported channel counters never become observed event counters.
        """
        from .windows_deployment import validate_heartbeat
        with self.lock:
            if not self.authenticate(identifier, token):
                raise SourceError("接入令牌无效", 401)
            report = validate_heartbeat(payload)
            source = deepcopy(self._get(identifier))
            if source.get("input_kind") == "public_replay":
                raise SourceError("公开日志重放不能报告实际 Windows 主机心跳", 403)
            sessions = source.setdefault("collector_sessions", {})
            previous = sessions.get(report["collector_id"])
            body_hash = digest(report)
            if previous and report["sequence"] <= previous["sequence"]:
                if report["sequence"] != previous["sequence"] or body_hash != previous["body_sha256"]:
                    raise SourceError("采集器心跳序号已过期或相同序号内容变化", 409)
                collector = source.setdefault("collector", {})
                collector["duplicate_heartbeats"] = collector.get("duplicate_heartbeats", 0) + 1
                self._commit(source)
                return {"accepted": True, "duplicate": True, "server_received_at": previous["server_received_at"],
                        "source_enabled": source["enabled"]}
            if not previous and len(sessions) >= 8:
                raise SourceError("此日志源已有 8 个采集器实例，请为新安装创建独立日志源", 409)
            received = now()
            sessions[report["collector_id"]] = {"sequence": report["sequence"], "body_sha256": body_hash, "server_received_at": received}
            collector = source.setdefault("collector", {})
            collector.setdefault("first_seen_at", received)
            collector.update(reported=report, server_received_at=received,
                             heartbeat_count=collector.get("heartbeat_count", 0) + 1)
            self._commit(source)
            return {"accepted": True, "duplicate": False, "server_received_at": received,
                    "source_enabled": source["enabled"]}

    def ingest(self, identifier, token, payload, *, _origins=None):
        with self.lock:
            if not self.authenticate(identifier, token):
                raise SourceError("接入令牌无效", 401)
            current = self._get(identifier)
            if current.get("input_kind") == "public_replay" and _origins is None:
                raise SourceError("公开重放来源仅接纳经过固定数据核验的内部投递", 403)
            if not current["enabled"]:
                raise SourceError("日志源已暂停；采集器应保留待发送批次", 409)
            if not isinstance(payload, dict) or set(payload) - {"batch_id", "events", "notices"}:
                raise SourceError("接入内容仅支持 batch_id、events、notices")
            batch_id, events = payload.get("batch_id"), payload.get("events")
            if not isinstance(batch_id, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", batch_id):
                raise SourceError("batch_id 无效")
            if not isinstance(events, list) or len(events) > 500 or any(not isinstance(v, dict) for v in events):
                raise SourceError("每批最多 500 个 Windows 事件对象")
            notices = payload.get("notices", [])
            if not isinstance(notices, list) or len(notices) > 20:
                raise SourceError("notice 数量无效")
            clean = []
            for notice in notices:
                if not isinstance(notice, dict) or any(not isinstance(notice.get(k), str) for k in ("code", "message")):
                    raise SourceError("notice 需要 code 与 message")
                if len(notice["code"]) > 80 or len(notice["message"]) > 500:
                    raise SourceError("notice 超出长度限制")
                clean.append({"code": notice["code"], "message": notice["message"], "severity": "warning", "origin": "collector_reported"})
            if not events and not clean:
                raise SourceError("空批次没有事件或采集状态")
            body_hash = digest(payload if _origins is None else {"payload": payload, "public_origins": _origins})
            receipt = current["receipts"].get(batch_id)
            if receipt:
                if receipt["body_sha256"] != body_hash:
                    raise SourceError("相同 batch_id 对应不同内容，拒绝覆盖", 409)
                updated = deepcopy(current)
                updated["stats"]["duplicate_batches"] += 1
                self._commit(updated)
                return {"accepted": True, "duplicate": True, **receipt}
            lines = [json.dumps(v, ensure_ascii=False, separators=(",", ":"), allow_nan=False) for v in events]
            if sum(len(v.encode()) + 1 for v in lines) > 1024 * 1024 or any(len(v) > 65536 for v in lines):
                raise SourceError("事件批次超过 1 MiB 或单条 65536 字符；未截断")
            source = deepcopy(current)
            try:
                delivery = [{"raw": raw, "publisher_batch_id": batch_id,
                             **({"public_dataset": deepcopy(_origins[i])} if _origins is not None else {})} for i, raw in enumerate(lines)]
                result = self._process(source, delivery, clean)
            except Exception as exc:
                failed = deepcopy(current)
                message = str(exc)[:300] if isinstance(exc, (OSError, ValueError)) else "内部处理失败；原批次未确认，日志源状态未推进。"
                failed.update(status="error", last_error={"code": "processing_error", "message": message})
                self._commit(failed)
                if isinstance(exc, (OSError, ValueError)):
                    raise
                raise SourceError(message, 503) from None
            receipt = {"body_sha256": body_hash, "analysis_id": result.get("analysis_id"), "received": len(lines), "new_records": result.get("new_records", 0),
                       "duplicate_records": result.get("duplicate_records", 0), "acknowledged_at": now()}
            source["receipts"][batch_id] = receipt
            while len(source["receipts"]) > 512:
                del source["receipts"][next(iter(source["receipts"]))]
            self._commit(source)
            return {"accepted": True, "duplicate": False, **receipt}

    def poll(self, identifier):
        with self.lock:
            current = self._get(identifier)
            if current["kind"] != "file":
                raise SourceError("HTTP 日志源等待采集器推送")
            if not current["enabled"]:
                raise SourceError("日志源已暂停", 409)
            source = deepcopy(current)
            try:
                read = read_batch(source["path"], source["cursor"],
                                  max_line_chars=65536 if source["format"] == "windows_event" else 4096,
                                  forbidden_roots=(self.directory,))
                source["last_poll_at"] = now()
                result = self._process(source, read["lines"], read["notices"])
                source["cursor"] = read["cursor"]
                source["pending_bytes"] = read["pending_bytes"]
                self._commit(source)
                return {"source": self._public(source, True), **result}
            except Exception as exc:
                failed = deepcopy(current)
                message = str(exc)[:300] if isinstance(exc, (OSError, ValueError)) else "内部处理失败；原文件断点保持不变。"
                failed.update(status="error", last_poll_at=now(), last_error={"code": getattr(exc, "code", "processing_error"), "message": message})
                self._commit(failed)
                raise SourceError("采集未推进断点：" + message[:250]) from None

    def _process(self, source, lines, notices):
        self._notice(source, notices)
        source["status"], source["last_error"] = "active", None
        if not lines:
            return {"analysis_id": None, "new_records": 0}
        incoming = []
        # Canonical JSON identity removes whitespace/key-order redeliveries, but
        # original raw bytes are retained for every first delivery and its audit.
        known = set(source.setdefault("event_fingerprints", []))
        if source["format"] == "windows_event" and not known:
            source["event_fingerprints"] = list(dict.fromkeys(self._event_key(row["raw"]) for row in source["ring"]))[-MAX_EVENT_FINGERPRINTS:]
            known.update(source["event_fingerprints"])
        fresh, duplicates = [], 0
        for line in lines:
            key = self._event_key(line["raw"])
            if source["format"] == "windows_event" and line["raw"].strip() and key in known:
                duplicates += 1
                continue
            if source["format"] == "windows_event" and line["raw"].strip():
                known.add(key)
                fresh.append(key)
            source["sequence"] += 1
            incoming.append({**line, "origin_id": source["id"] + ":" + str(source["sequence"]), "received_at": now()})
        source["stats"]["duplicate_records"] = source["stats"].get("duplicate_records", 0) + duplicates
        if not incoming:
            source["stats"]["received_lines"] += len(lines)
            source["last_received_at"] = now()
            return {"analysis_id": None, "new_records": 0, "new_alerts": 0, "duplicate_records": duplicates}
        if source["format"] == "windows_event" and len(source.setdefault("delivery_outbox", [])) >= MAX_DELIVERY_OUTBOX:
            raise SourceError("实时案件待交付队列达到 512 批上限；未确认接收，请待工作台处理后重试。", 503)
        blanks = sum(not row["raw"].strip() for row in incoming)
        source["stats"]["blank_lines"] = source["stats"].get("blank_lines", 0) + blanks
        if blanks == len(incoming):
            source["stats"]["received_lines"] += len(lines)
            source["last_received_at"] = now()
            return {"analysis_id": None, "new_records": len(lines), "new_alerts": 0}
        merged = source["ring"] + incoming
        size = sum(len(r["raw"].encode()) + 1 for r in merged)
        dropped = 0
        while len(merged) > MAX_RETAINED or size > MAX_BUFFER_BYTES:
            size -= len(merged[0]["raw"].encode()) + 1
            merged.pop(0)
            dropped += 1
        # Never acknowledge new entries that have already fallen outside the
        # analysis window. Sender should split into smaller batches instead.
        incoming_ids = {r["origin_id"] for r in incoming}
        if not incoming_ids.issubset({r["origin_id"] for r in merged}):
            raise SourceError("本批新事件超出保留窗口；请减小采集批次，未确认接收", 413)
        analysis_id = uuid.uuid4().hex[:16]
        runner = AnalysisRunner(analysis_id, {"filename": source["name"][:80] + ".jsonl", "text": "\n".join(r["raw"] for r in merged),
                                            "format": source["format"], "window_seconds": source["window_seconds"], "threshold": source["threshold"]})
        runner.r["provenance"]["collection"] = {"source_id": source["id"], "source_name": source["name"], "kind": source["kind"],
                                                "origins": [{"line": i, **{k: v for k, v in item.items() if k != "raw"}} for i, item in enumerate(merged, 1)],
                                                "window_dropped_records": source["buffer"]["dropped_records"] + dropped}
        if source.get("input_kind") == "public_replay":
            runner.r["provenance"]["collection"].update(input_kind="public_replay", public_dataset=deepcopy(source["public_dataset"]))
        result = runner.execute()
        if result["status"] != "completed" or not result["audit"]["valid"]:
            raise SourceError("本批分析未完整封存；断点与接收确认保持不变", 503)
        self.analysis_sink(result)
        if source["format"] == "windows_event":
            from .windows_deployment import observe_events
            observe_events(source, [r for r in result["records"]
                                    if 0 < r["line"] <= len(merged) and merged[r["line"] - 1]["origin_id"] in incoming_ids])
        source["ring"] = merged
        source["buffer"] = {"records": len(merged), "bytes": size, "dropped_records": source["buffer"]["dropped_records"] + dropped}
        source["last_analysis_id"], source["last_received_at"] = analysis_id, now()
        valid_lines = {r["line"] for r in result["records"]}
        parsed_new = sum(i in valid_lines for i, record in enumerate(merged, 1) if record["origin_id"] in incoming_ids)
        source["stats"]["received_lines"] += len(lines)
        source["stats"]["parsed_records"] += parsed_new
        source["stats"]["unsupported_records"] += len(incoming) - parsed_new - blanks
        source["stats"]["batches"] += 1
        new_alerts = 0
        for finding in result["detections"] + result["correlations"]:
            origins = [merged[i - 1]["origin_id"] for i in finding["line_ids"]]
            # Grouped Sigma findings should only alert once per matching origin;
            # correlations are deduplicated by their exact supporting origin set.
            groups = [[origin] for origin in origins if origin in incoming_ids] if finding["source"] == "sigma" else [origins]
            for group in groups:
                fingerprint = digest({"source": source["id"], "rule": finding["rule_id"], "origins": group})
                if fingerprint in source["alert_fingerprints"]:
                    continue
                source["alert_fingerprints"].append(fingerprint)
                indices = [i for i, origin in enumerate(origins) if origin in set(group)]
                alert = {k: deepcopy(finding.get(k)) for k in ("title", "severity", "rule_id", "source", "author", "source_url", "license", "description")}
                alert.update(id=fingerprint[:24], analysis_id=analysis_id, created_at=now(), origin_ids=group,
                             evidence_ids=[finding["evidence_ids"][i] for i in indices], line_ids=[finding["line_ids"][i] for i in indices],
                             match_count=len(group), disposition="open", note="")
                source["alerts"].append(alert)
                new_alerts += 1
        source["stats"]["alerts"] += new_alerts
        source["stats"]["alerts_evicted"] += max(0, len(source["alerts"]) - 200)
        source["alerts"] = source["alerts"][-200:]
        source["alert_fingerprints"] = source["alert_fingerprints"][-10000:]
        source["recent_batches"].append({"id": analysis_id, "created_at": result["created_at"], "new_records": len(lines), "parsed_records": parsed_new,
                                         "detection_count": result["overview"]["detection_count"], "correlation_count": result["overview"]["correlation_count"], "new_alerts": new_alerts})
        source["recent_batches"] = source["recent_batches"][-30:]
        if source["format"] == "windows_event":
            source["event_fingerprints"] = (source["event_fingerprints"] + fresh)[-MAX_EVENT_FINGERPRINTS:]
            # Only visible after the caller atomically commits cursor/receipt.
            source["delivery_outbox"].append({"analysis_id": analysis_id, "source_id": source["id"],
                "source_name": source["name"], "sequence": source["stats"]["batches"], "committed_at": now(),
                "new_records": len(incoming), "duplicate_records": duplicates})
        return {"analysis_id": analysis_id, "new_records": len(incoming), "new_alerts": new_alerts,
                "duplicate_records": duplicates}

    @staticmethod
    def _event_key(raw):
        try:
            return digest(json.loads(raw))
        except (ValueError, TypeError):
            return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def committed_windows_batches(self):
        """Outbox rows have durable source receipt/cursor commits, no live locks."""
        with self.lock:
            return deepcopy([row for source in self.states.values()
                             for row in source.get("delivery_outbox", [])])

    def acknowledge_delivery(self, source_id, sequence):
        """Scheduler persists its queue first; repeated acknowledgements are safe."""
        with self.lock:
            current = self._get(source_id)
            kept = [row for row in current.get("delivery_outbox", []) if row["sequence"] > sequence]
            if len(kept) != len(current.get("delivery_outbox", [])):
                source = deepcopy(current)
                source["delivery_outbox"] = kept
                self._commit(source)

    def review(self, identifier, alert_id, payload):
        if not isinstance(payload, dict) or set(payload) - {"disposition", "note"}:
            raise SourceError("告警复核仅支持 disposition 和 note")
        disposition, note = payload.get("disposition"), payload.get("note", "")
        if disposition not in ("open", "reviewed", "dismissed") or not isinstance(note, str) or len(note) > 500:
            raise SourceError("无效复核状态或备注过长")
        with self.lock:
            source = deepcopy(self._get(identifier))
            alert = next((a for a in source["alerts"] if a["id"] == alert_id), None)
            if not alert:
                raise SourceError("告警不存在或已超出保留范围", 404)
            alert.update(disposition=disposition, note=note, reviewed_at=now())
            self._commit(source)
            return {"source": self._public(source, True)}
