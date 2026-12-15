"""Public, source-scoped Windows enrollment bundles and bounded health reports.

Bundles never contain ingest tokens or model credentials. Health fields sent by
collectors are explicitly self-reports; only server observation advances event
receipt counters. Administrative provisioning stays on the loopback application.
"""
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
from importlib import resources
import io
import ipaddress
import json
from pathlib import Path
import re
import ssl
from urllib.parse import urlsplit
import zipfile

from .sources import SourceError, now

CHANNELS = ("Security", "Microsoft-Windows-Sysmon/Operational")
SCRIPTS = ("windows.ps1", "windows-common.ps1", "windows-install.ps1", "windows-run.ps1", "windows-check.ps1", "windows-uninstall.ps1",
           "windows-sysmon-setup.ps1", "windows-sysmon-config.xml", "windows-traffic.ps1")
HEARTBEAT_STALE_SECONDS = 120


def _text(value, name, limit, optional=False):
    if value is None and optional:
        return None
    if not isinstance(value, str) or len(value) > limit or (not optional and not value) or any(ord(c) < 32 for c in value):
        raise SourceError(name + " 无效")
    return value


def _stamp(value, name):
    if value is None or value == "":
        return None
    _text(value, name, 50)
    try:
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if stamp.tzinfo is None or stamp.utcoffset() is None:
            raise ValueError()
    except ValueError:
        raise SourceError(name + " 需要带时区的 ISO 时间") from None
    return value


def _integer(value, name, maximum=2 ** 53 - 1):
    if type(value) is not int or not 0 <= value <= maximum:
        raise SourceError(name + " 必须为范围内整数")
    return value


def validate_heartbeat(payload):
    allowed = {"collector_id", "sequence", "collector_version", "host", "os", "status", "channels", "last_delivery_utc", "pending_events", "pending_batch_id", "error_code"}
    if not isinstance(payload, dict) or set(payload) - allowed:
        raise SourceError("采集器状态包含不支持的字段")
    cid = payload.get("collector_id")
    if not isinstance(cid, str) or not re.fullmatch(r"[a-fA-F0-9]{32}|[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}", cid):
        raise SourceError("collector_id 必须为持久保存的 UUID")
    sequence = _integer(payload.get("sequence"), "sequence")
    if not sequence:
        raise SourceError("sequence 应大于零")
    result = {"collector_id": cid.lower(), "sequence": sequence,
              "collector_version": _text(payload.get("collector_version"), "collector_version", 40),
              "host": _text(payload.get("host"), "host", 255), "os": _text(payload.get("os", "Windows"), "os", 160),
              "status": payload.get("status"), "channels": {}}
    if result["status"] not in ("ok", "degraded", "error", "starting"):
        raise SourceError("采集器 status 无效")
    channels = payload.get("channels")
    if not isinstance(channels, dict) or not channels or set(channels) - set(CHANNELS):
        raise SourceError("channels 仅支持 Security 与 Sysmon")
    for channel, report in channels.items():
        if not isinstance(report, dict) or set(report) - {"status", "last_read_utc", "last_accepted_utc", "accepted_events", "last_record_id", "last_error"}:
            raise SourceError("通道状态字段无效")
        if report.get("status") not in ("ok", "missing", "disabled", "access_denied", "error", "not_checked"):
            raise SourceError("通道 status 无效")
        result["channels"][channel] = {"status": report["status"],
            "last_read_utc": _stamp(report.get("last_read_utc"), "last_read_utc"),
            "last_accepted_utc": _stamp(report.get("last_accepted_utc"), "last_accepted_utc"),
            "accepted_events": _integer(report.get("accepted_events", 0), "accepted_events"),
            "last_record_id": _integer(report.get("last_record_id", 0), "last_record_id", 2 ** 63 - 1),
            "last_error": _text(report.get("last_error"), "last_error", 300, True)}
    result.update(last_delivery_utc=_stamp(payload.get("last_delivery_utc"), "last_delivery_utc"),
                  pending_events=_integer(payload.get("pending_events", 0), "pending_events", 1000000),
                  pending_batch_id=_text(payload.get("pending_batch_id"), "pending_batch_id", 128, True),
                  error_code=_text(payload.get("error_code"), "error_code", 80, True))
    return result


def public_collector(source):
    collector = deepcopy(source.get("collector") or {})
    collector.setdefault("reported", None)
    collector.setdefault("server_received_at", None)
    collector.setdefault("first_seen_at", None)
    collector.setdefault("last_new_event_at", None)
    collector.setdefault("observed_channels", {})
    collector.setdefault("heartbeat_count", 0)
    collector.setdefault("duplicate_heartbeats", 0)
    collector["reported_trust"] = "collector_self_report"
    collector["stale_after_seconds"] = HEARTBEAT_STALE_SECONDS
    collector["age_seconds"] = None
    collector["connection"] = "never_seen"
    stamp = collector["server_received_at"]
    if stamp:
        try:
            age = max(0, (datetime.now(timezone.utc) - datetime.fromisoformat(stamp.replace("Z", "+00:00"))).total_seconds())
            collector["age_seconds"] = int(age)
            collector["connection"] = "online" if age <= HEARTBEAT_STALE_SECONDS else "stale"
        except (ValueError, TypeError):
            collector["connection"] = "stale"
    return collector


def valid_collector_state(source):
    """Do not silently recover malformed host telemetry as live state."""
    collector, sessions = source.get("collector", {}), source.get("collector_sessions", {})
    if not isinstance(collector, dict) or not isinstance(sessions, dict) or len(sessions) > 8:
        return False
    try:
        for stamp in (collector.get("server_received_at"), collector.get("last_new_event_at"), collector.get("first_seen_at")):
            _stamp(stamp, "server timestamp")
        for key in ("heartbeat_count", "duplicate_heartbeats"):
            _integer(collector.get(key, 0), key)
        if collector.get("reported") is not None and validate_heartbeat(collector["reported"]) != collector["reported"]:
            return False
        observed = collector.get("observed_channels", {})
        if not isinstance(observed, dict) or set(observed) - set(CHANNELS):
            return False
        for report in observed.values():
            if not isinstance(report, dict):
                return False
            _integer(report.get("accepted_events"), "accepted_events")
            _stamp(report.get("last_received_at"), "last_received_at")
            _stamp(report.get("last_event_time"), "last_event_time")
            if report.get("last_record_id") is not None:
                _integer(report["last_record_id"], "last_record_id", 2 ** 63 - 1)
            _text(report.get("last_host"), "last_host", 255)
        for cid, receipt in sessions.items():
            if not isinstance(cid, str) or not re.fullmatch(r"[a-f0-9]{32}|[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", cid) or not isinstance(receipt, dict):
                return False
            if not _integer(receipt.get("sequence"), "sequence") or not re.fullmatch(r"[a-f0-9]{64}", str(receipt.get("body_sha256"))):
                return False
            if not _stamp(receipt.get("server_received_at"), "server_received_at"):
                return False
    except SourceError:
        return False
    return True


def observe_events(source, records):
    """Advance only after sealed analysis of previously unseen event records."""
    if not records:
        return
    collector = source.setdefault("collector", {})
    received = now()
    collector["last_new_event_at"] = received
    observed = collector.setdefault("observed_channels", {})
    for record in records:
        channel = record.get("fields", {}).get("Channel")
        if channel not in CHANNELS:
            continue
        item = observed.setdefault(channel, {"accepted_events": 0})
        item["accepted_events"] += 1
        item.update(last_received_at=received, last_event_time=record.get("timestamp_iso"),
                    last_record_id=record.get("fields", {}).get("EventRecordID"), last_host=record.get("host"))


def validate_server_url(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 300 or any(ord(c) < 33 for c in value):
        raise SourceError("服务器地址无效")
    try:
        parts = urlsplit(value)
        host, port = parts.hostname, parts.port
    except ValueError:
        raise SourceError("服务器地址无效") from None
    if parts.scheme not in ("http", "https") or not host or parts.username or parts.password or parts.query or parts.fragment or parts.path not in ("", "/"):
        raise SourceError("填写服务器根地址，不含凭据、路径、查询或片段")
    loopback = False
    try:
        loopback = loopback or ipaddress.ip_address(host).is_loopback
    except ValueError:
        pass
    if parts.scheme == "http" and not loopback:
        raise SourceError("远程 Windows 接入必须使用 HTTPS；HTTP 仅允许本机回环地址")
    if port is not None and not 1 <= port <= 65535:
        raise SourceError("服务器端口无效")
    return value.rstrip("/")


class DeploymentManager:
    def __init__(self, app, writer):
        self.app, self.writer = app, writer
        self.directory = app.data_dir / "windows-deployments"

    def defaults(self):
        gateway = getattr(self.app, "ingest_gateway_public", None) or {}
        return {"channels": list(CHANNELS), "poll_seconds": 5, "start_position": "end",
                "server_url": gateway.get("server_url"),
                "gateway": {k: deepcopy(v) for k, v in gateway.items() if k in ("server_url", "certificate_sha256", "listen_host", "port", "allowed_client_ips", "enabled")},
                "credentials": "source_token_prompt", "requires_windows_host": True}

    def _source(self, identifier):
        source = self.app.sources.get(identifier)
        if source["kind"] != "http" or source["format"] != "windows_event" or source.get("input_kind") == "public_replay":
            raise SourceError("Windows 部署包需要 HTTP Windows 事件日志源")
        return source

    def _validate(self, identifier, data):
        allowed = {"server_url", "channels", "poll_seconds", "start_position", "server_certificate_sha256"}
        if not isinstance(data, dict) or set(data) - allowed:
            raise SourceError("部署配置包含不支持的字段；接入令牌请在 Windows 安装时输入")
        base = validate_server_url(data.get("server_url"))
        channels = data.get("channels", list(CHANNELS))
        if not isinstance(channels, list) or not channels or any(not isinstance(v, str) for v in channels) or len(set(channels)) != len(channels) or set(channels) - set(CHANNELS):
            raise SourceError("请选择 Security 与/或 Sysmon 通道")
        poll = data.get("poll_seconds", 5)
        if type(poll) is not int or not 2 <= poll <= 300:
            raise SourceError("采集间隔应为 2—300 秒")
        start = data.get("start_position", "end")
        if start not in ("end", "beginning"):
            raise SourceError("首次断点应为 end 或 beginning")
        config = {"schema_version": 1, "source_id": identifier,
                  "endpoint": base + "/api/sources/" + identifier + "/ingest",
                  "heartbeat_endpoint": base + "/api/sources/" + identifier + "/heartbeat",
                  "channels": channels, "poll_seconds": poll, "start_position": start}
        sha = data.get("server_certificate_sha256")
        if sha not in (None, ""):
            if not isinstance(sha, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", sha):
                raise SourceError("服务器证书 SHA-256 应为 64 位十六进制")
            config["server_certificate_sha256"] = sha.lower()
        return config

    def configure(self, identifier, data):
        self._source(identifier)
        config = self._validate(identifier, data)
        self.writer(self.directory / (identifier + ".json"), {"config": config, "configured_at": now()})
        return self.get(identifier)

    def get(self, identifier):
        self._source(identifier)
        path = self.directory / (identifier + ".json")
        result = {"configured": False, "source_id": identifier, "config": None, "defaults": self.defaults(),
                  "bundle_path": "/api/sources/" + identifier + "/deployment.zip", "contains_credentials": False}
        if not path.exists():
            return result
        try:
            if path.stat().st_size > 8192:
                raise ValueError()
            saved = json.loads(path.read_text(encoding="utf-8"))
            config = saved["config"]
            base = config["endpoint"].removesuffix("/api/sources/" + identifier + "/ingest")
            checked = self._validate(identifier, {"server_url": base, **{k: config[k] for k in ("channels", "poll_seconds", "start_position", "server_certificate_sha256") if k in config}})
            if config != checked:
                raise ValueError()
        except (ValueError, OSError, KeyError, TypeError):
            raise SourceError("已保存的部署配置损坏；请重新保存配置", 409) from None
        result.update(configured=True, config=checked, configured_at=saved.get("configured_at"))
        return result

    def bundle(self, identifier):
        saved = self.get(identifier)
        if not saved["configured"]:
            raise SourceError("请先保存 Windows 部署配置", 409)
        config = saved["config"]
        files = {"config.json": json.dumps(config, ensure_ascii=False, indent=2).encode("utf-8")}
        for name in SCRIPTS:
            try:
                files[name] = resources.files("agentguard").joinpath("collectors").joinpath(name).read_bytes()
            except FileNotFoundError:
                raise SourceError("Windows 部署脚本尚未安装完整", 503) from None
        gateway = getattr(self.app, "ingest_gateway_public", None) or {}
        pem = gateway.get("certificate_pem")
        if config.get("server_certificate_sha256") and pem:
            try:
                der = ssl.PEM_cert_to_DER_cert(pem)
            except (ValueError, TypeError):
                raise SourceError("接入网关公开证书无效", 503) from None
            if hashlib.sha256(der).hexdigest() != config["server_certificate_sha256"]:
                raise SourceError("部署配置证书指纹与当前接入网关不一致，请重新配置", 409)
            files["server-certificate.cer"] = der
        elif config.get("server_certificate_sha256"):
            raise SourceError("配置指定了证书指纹，但接入网关未提供对应公开证书", 409)
        install = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\\windows-install.ps1 -ConfigPath .\\config.json"
        if "server-certificate.cer" in files:
            install += " -TrustedCertificatePath .\\server-certificate.cer"
        files["INSTALL.txt"] = ("Windows 主机部署\r\n\r\n1. 将整个目录解压到 Windows，在管理员 PowerShell 中进入该目录。\r\n2. 运行：\r\n" + install + "\r\n3. 按提示输入此日志源接入令牌。令牌仅在创建或轮换时显示，包内不包含令牌。\r\n4. 查看检查结果及工作台主机状态；未收到实际事件前，不代表真实主机采集完成。\r\n\r\n安装器将检查 Security 与 Sysmon 通道，持久保存断点并创建开机运行任务。模型 API 密钥只保留在分析服务器。\r\n\r\n若主机尚未安装 Sysmon，可从 Microsoft 官方渠道获取与主机架构相符的 Sysmon 程序，再单独运行：\r\npowershell.exe -NoProfile -ExecutionPolicy Bypass -File .\\windows-sysmon-setup.ps1 -SysmonPath C:\\本地路径\\Sysmon64.exe\r\n该可选步骤使用附带 windows-sysmon-config.xml；已有 Sysmon 时拒绝覆盖原配置，且不会自动同意许可条款。\r\n").encode("utf-8")
        files["INSTALL.txt"] += ("\r\n可选流量采集：windows-traffic.ps1 使用已安装的 Wireshark/Npcap。先以 -ListInterfaces 查看网卡，再明确指定 -InterfaceIndex、-Hosts 或 -Ports、-OutputPath（不存在的本地 .pcap 文件）。\r\n本版本已做脚本语法和本机流程验证，尚无 Windows 实机抓包验证。\r\n在同一台 Windows 上运行工作台时，可在流量分析页选择“持续读取 PCAP”跟踪该文件；再在工作台将其与本主机 Windows 日志源绑定到同一网络范围。若工作台位于另一台机器，当前需传输 PCAP 后导入，不会自动远程上传抓包文件。\r\n").encode("utf-8")
        files["manifest.json"] = json.dumps({"source_id": identifier, "schema_version": 1, "contains_credentials": False,
            "files": {name: hashlib.sha256(raw).hexdigest() for name, raw in files.items()}}, indent=2).encode()
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
            for name, raw in files.items():
                archive.writestr(name, raw)
        return out.getvalue()
