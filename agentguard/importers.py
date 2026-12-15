"""Conservative, local-only OpenSSH text adapters. Never open paths or run commands.

This is a projection of supplied text, not sshd's effective configuration parser.
See https://man.openbsd.org/sshd_config for Match, Include and first-value semantics.
"""
import hashlib
import ipaddress
import json
import re
import shlex

from .scenarios import records, validate_custom
from .security import make_evidence, project_evidence

MAX_BYTES = 96 * 1024
AUTH = re.compile(r"^(Failed|Accepted) (password|publickey) for (invalid user )?(\S+) from (\S+) port (\d+)(?:\s.*)?$")
INVALID = re.compile(r"^Invalid user (\S+) from (\S+) port (\d+)(?:\s.*)?$")
DAEMON = re.compile(r"\bsshd(?:-session)?(?:\[(\d+)\])?:\s*")
STAMP = re.compile(r"^(?:<\d+>)?(?:(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)|([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}))")
CONFIG_KEYS = {"passwordauthentication": "password_auth", "permitrootlogin": "permit_root_login", "listenaddress": "admin_bind"}


def _file(value, kind):
    if value is None:
        return None
    if not isinstance(value, dict) or set(value) - {"filename", "text"}:
        raise ValueError("导入文件需要 filename 和 text 字段")
    body = value.get("text")
    name = value.get("filename", "auth.log" if kind == "auth_log" else "sshd_config")
    if not isinstance(body, str) or not isinstance(name, str) or not name or len(name) > 120:
        raise ValueError("文件名应为 1—120 字符，文件内容应为 UTF-8 文本")
    if "\x00" in body or "\ufffd" in body or any(ord(c) < 32 for c in name):
        raise ValueError("文件包含二进制内容、解码替换字符或无效文件名，请使用 UTF-8 文本")
    raw = body.encode("utf-8")
    if len(raw) > MAX_BYTES:
        raise ValueError("单次原始文本最多 96 KiB，请缩小输入范围")
    return {"filename": name, "text": body, "sha256": hashlib.sha256(raw).hexdigest(), "kind": kind}


def _address(raw):
    """Literal IPv4/IPv6 only; no DNS or network access."""
    return str(ipaddress.ip_address(raw))


def _listen(raw):
    if raw.startswith("["):
        found = re.fullmatch(r"\[([^]]+)\](?::(\d+))?", raw)
        if not found:
            raise ValueError()
        address, port = found.groups()
    else:
        address, port = raw, None
        try:
            return _address(address)
        except ValueError:
            if raw.count(":") != 1:
                raise
            address, port = raw.rsplit(":", 1)
    if port is not None and (not port.isdigit() or not 1 <= int(port) <= 65535):
        raise ValueError()
    return _address(address)


def preview_import(payload):
    """Return a reviewable projection; ``ready`` gates UI adoption, not execution."""
    allowed = {"name", "auth_log", "sshd_config", "acknowledgements", "config_resolution", "config_resolution_note", "use_config"}
    if not isinstance(payload, dict) or set(payload) - allowed:
        raise ValueError("导入请求包含不支持的字段")
    files = [item for item in (_file(payload.get("auth_log"), "auth_log"), _file(payload.get("sshd_config"), "sshd_config")) if item]
    if not files or sum(len(f["text"].encode("utf-8")) for f in files) > MAX_BYTES:
        raise ValueError("请提供原始日志或 sshd_config；合计最多 96 KiB")
    if "config_resolution" in payload and not payload.get("sshd_config"):
        raise ValueError("人工配置确认需要提供对应的 sshd_config 文本")
    ack = payload.get("acknowledgements", {})
    if not isinstance(ack, dict) or set(ack) - {"partial_logs", "ssh_listener_as_admin"} or any(type(v) is not bool for v in ack.values()):
        raise ValueError("acknowledgements 应为支持项的布尔值对象")
    if "use_config" in payload and type(payload["use_config"]) is not bool:
        raise ValueError("use_config 应为布尔值")
    name = payload.get("name", "OpenSSH 导入审查")
    if not isinstance(name, str) or not name.strip() or len(name) > 80:
        raise ValueError("任务名称应为 1—80 字符")
    summary = dict.fromkeys(("log_total_lines", "log_parsed_lines", "log_unsupported_lines", "log_blank_lines", "log_records", "config_total_lines", "config_recognized_lines", "config_unsupported_lines", "config_comment_or_blank_lines"), 0)
    warnings, unsupported, actions, logs = [], [], [], []
    config, config_sources, config_ambiguous, used_listener = {}, [], False, False

    def warn(code, message, severity="warning", line=None):
        item = {"code": code, "severity": severity, "message": message}
        if line is not None:
            item["line"] = line
        warnings.append(item)

    def skip(kind, line, raw, reason):
        summary["log_unsupported_lines" if kind == "auth_log" else "config_unsupported_lines"] += 1
        unsupported.append({"source": kind, "line": line, "text": raw, "reason": reason})

    for source in files:
        kind, filename = source["kind"], source["filename"]
        if kind == "auth_log":
            pending = {}
            missing_time = 0
            for number, raw in enumerate(source["text"].splitlines(), 1):
                summary["log_total_lines"] += 1
                if not raw.strip():
                    summary["log_blank_lines"] += 1
                    continue
                daemon = DAEMON.search(raw)
                message = raw[daemon.end():] if daemon else raw.strip()
                matched, invalid = AUTH.fullmatch(message), INVALID.fullmatch(message)
                if not matched and not invalid:
                    skip(kind, number, raw, "不属于已支持的 OpenSSH 认证结果格式")
                    continue
                if matched:
                    outcome, method, invalid_user, user, address, port = matched.groups()
                    if outcome == "Accepted" and invalid_user:
                        skip(kind, number, raw, "Accepted 与 invalid user 语义矛盾")
                        continue
                else:
                    user, address, port = invalid.groups()
                    outcome, method, invalid_user = "Failed", "invalid-user", True
                try:
                    address = _address(address)
                    if not 1 <= int(port) <= 65535 or len(user) > 200:
                        raise ValueError()
                except ValueError:
                    skip(kind, number, raw, "IP、端口或用户名无效；不进行 DNS 解析")
                    continue
                timestamp = STAMP.match(raw)
                stamp = next((v for v in timestamp.groups() if v), "") if timestamp else ""
                if not stamp:
                    missing_time += 1
                    stamp = f"时间未提供（原文件第 {number} 行）"
                note = f"OpenSSH 原始日志；文件 {filename}；行 {number}；SHA256 {source['sha256']}；认证方式 {method}\n{raw}"
                if len(note) > 2000:
                    skip(kind, number, raw, "源行过长，无法完整保存在 2000 字符审计 note 内；未截断")
                    continue
                # An Invalid user line may precede the first failed authentication
                # for the same process/endpoint. Count that event once, retain both.
                key = (raw[:daemon.start()] if daemon else "", daemon.group(1) if daemon else None, user, address, port)
                # Syslog timestamps differ between the paired lines, so use host
                # suffix rather than the full time-bearing prefix for correlation.
                if daemon and daemon.group(1):
                    prefix = raw[:daemon.start()].split()
                    key = (prefix[-1] if prefix else "", daemon.group(1), user, address, port)
                old = pending.get(key) if matched and invalid_user else None
                if old is not None:
                    combined = logs[old]["note"] + f"\n关联认证结果：行 {number}；方式 {method}\n{raw}"
                    if len(combined) > 2000:
                        skip(kind, number, raw, "关联源行过长，无法完整保存；未重复计数")
                        continue
                    logs[old]["note"] = combined
                    pending.pop(key, None)
                else:
                    logs.append({"timestamp": stamp, "user": user, "ip": address, "result": "success" if outcome == "Accepted" else "failure", "note": note})
                    if invalid:
                        pending[key] = len(logs) - 1
                summary["log_parsed_lines"] += 1
            if missing_time:
                warn("timestamp_missing", f"{missing_time} 行未提供可识别时间；保留为未知时间，不补造日期。当前失败阈值按输入批次计数，非时间窗口检测。")
        else:
            in_match, seen = False, set()
            for number, raw in enumerate(source["text"].splitlines(), 1):
                summary["config_total_lines"] += 1
                try:
                    tokens = shlex.split(raw, comments=True, posix=True)
                except ValueError:
                    skip(kind, number, raw, "引号未闭合，无法解析")
                    config_ambiguous = True
                    continue
                if not tokens:
                    summary["config_comment_or_blank_lines"] += 1
                    continue
                key, args = tokens[0].lower(), tokens[1:]
                if key in ("match", "include"):
                    config_ambiguous = True
                    in_match = in_match or key == "match"
                    skip(kind, number, raw, "条件块需连接上下文" if key == "match" else "外部文件未读取，无法求有效配置")
                    warn("conditional_config" if key == "match" else "include_not_expanded", "Match / Include 不会被扁平化或读取外部路径；请人工确认有效字段，或排除配置只分析日志。", line=number)
                    continue
                if key not in CONFIG_KEYS:
                    skip(kind, number, raw, "此配置项不在三项适配范围内")
                    continue
                if in_match:
                    skip(kind, number, raw, "位于 Match 条件块内，未当作全局有效值")
                    continue
                if len(args) != 1:
                    config_ambiguous = True
                    skip(kind, number, raw, "参数数量或路由域语法超出适配范围")
                    continue
                mapped, arg = CONFIG_KEYS[key], args[0]
                if key != "listenaddress" and key in seen:
                    summary["config_recognized_lines"] += 1
                    warn("duplicate_first_value", f"第 {number} 行 {tokens[0]} 为重复项；按首个已获得值保留，未用后值覆盖。", line=number)
                    continue
                seen.add(key)
                try:
                    if key == "listenaddress":
                        result = _listen(arg)
                        used_listener = True
                        if mapped in config and config[mapped] != result:
                            config_ambiguous = True
                            warn("multiple_listeners", "多个 ListenAddress 无法无损装入单一 admin_bind；请选择本次审查地址，不能据此评估全部监听地址。", line=number)
                    elif arg in ("yes", "no"):
                        result = arg == "yes"
                    else:
                        raise ValueError()
                except ValueError:
                    config_ambiguous = True
                    skip(kind, number, raw, "值无法无损映射：仅接受 yes/no 或 IP 形式的 ListenAddress；受限 root 登录模式不等同于 no")
                    continue
                config.setdefault(mapped, result)
                config_sources.append(f"第 {number} 行：{raw}")
                summary["config_recognized_lines"] += 1
            if summary["config_unsupported_lines"]:
                warn("config_scope_limited", f"{summary['config_unsupported_lines']} 行配置未纳入自动映射；只检查明确提供的三个字段，不补造发行版默认值。")
            if config_ambiguous:
                config = {}
            if payload.get("use_config") is False:
                config, used_listener = {}, False
                warn("config_excluded", "已人工排除配置文件；本次结果不包含该文件的配置审查。", "info")
            elif "config_resolution" in payload:
                resolution = payload["config_resolution"]
                if not isinstance(resolution, dict) or not resolution or set(resolution) - set(CONFIG_KEYS.values()):
                    raise ValueError("人工配置至少选择一个有效字段，字段限 password_auth、permit_root_login、admin_bind")
                context = payload.get("config_resolution_note", "")
                if not isinstance(context, str) or not context.strip() or len(context) > 300:
                    raise ValueError("人工配置需要 1—300 字符的适用上下文说明")
                validate_custom({"config": resolution})
                config = dict(resolution)
                if "admin_bind" in config:
                    config["admin_bind"] = _address(config["admin_bind"])
                used_listener = "admin_bind" in config
                config_ambiguous = False
                config_sources = [f"人工确认字段（仅适用声明上下文）：{context}"]
                warn("manual_config", "采用人工确认的部分有效字段，未自动求解 Match / Include；未选择字段保持未知。", "info")
            elif config_ambiguous:
                actions.append("resolve_config")
            if used_listener and payload.get("use_config") is not False:
                warn("ssh_listener_assumption", "ListenAddress 表示 SSH 服务监听地址。映射为 admin_bind 仅用于检查 SSH 全接口绑定，不证明公网可达，也不等同于其他管理面的暴露。")
                if not ack.get("ssh_listener_as_admin"):
                    actions.append("acknowledge_ssh_listener")
            if config:
                note = f"OpenSSH 配置适配；文件 {filename}；SHA256 {source['sha256']}；仅所列字段，缺失值未知。"
                if used_listener:
                    note += " admin_bind 仅代理 SSH ListenAddress，不代表其他管理面或公网可达。"
                note += "\n" + "\n".join(config_sources)
                if len(note) > 2000:
                    actions.append("reduce_config_input")
                    warn("config_note_too_long", "配置源行过长，无法完整保存审计说明；请缩小配置输入范围，未截断。", "error")
                    config = {}
                else:
                    config["note"] = note
    summary["log_records"] = len(logs)
    if summary["log_unsupported_lines"]:
        warn("partial_logs", f"{summary['log_unsupported_lines']} 行日志未解析，不作为成功或无风险记录；请逐行查看原因。")
        if not ack.get("partial_logs"):
            actions.append("acknowledge_partial_logs")
    if len(logs) > 200:
        actions.append("reduce_log_input")
        warn("too_many_records", f"解析得到 {len(logs)} 条认证记录，超过 200 条上限；未静默截断，请缩小输入范围。", "error")
    # Keep import coverage in the evidence-bound notes as well as the preview;
    # future runs and exported audit bundles must retain this limitation.
    scope_note = (f"\n导入覆盖：日志共 {summary['log_total_lines']} 行，识别 {summary['log_parsed_lines']} 行，"
                  f"未支持 {summary['log_unsupported_lines']} 行，形成 {len(logs)} 条认证记录；"
                  "未支持内容未分析，不代表无风险；失败阈值按输入批次计数。")
    for row in logs:
        if len(row["note"] + scope_note) > 2000:
            actions.append("reduce_payload")
            warn("audit_note_too_long", "源行连同覆盖说明超过审计备注上限，请缩短单行或缩小材料；未截断。", "error")
            break
        row["note"] += scope_note
    if config:
        suffix = f"\n配置适配覆盖：识别 {summary['config_recognized_lines']} 行，未支持 {summary['config_unsupported_lines']} 行；不评估未列字段。"
        if len(config["note"] + suffix) > 2000:
            actions.append("reduce_config_input")
        else:
            config["note"] += suffix
    custom = {"name": name, "auth_logs": logs, "config": config}
    if not logs and not config:
        actions.append("provide_supported_input")
    if len(json.dumps(custom, ensure_ascii=False).encode("utf-8")) > 112 * 1024:
        actions.append("reduce_payload")
        warn("normalized_input_too_large", "完整保留源行后的结构化输入超过请求大小限制，请缩小输入范围。", "error")
    if not actions:
        validate_custom(custom)
    projections = [(item, project_evidence(item)) for item in make_evidence(records(custom))]
    excluded = [{"source": item["source"], "reason": result["reason"]}
                for item, result in projections if not result["eligible"]]
    eligible_count = len(projections) - len(excluded)
    if excluded:
        warn("projection_excluded", f"已解析材料中 {len(excluded)} 条记录不满足当前结构化事实校验，运行时将被排除；解析成功不等于该记录已覆盖。")
    if projections and not eligible_count:
        actions.append("provide_projectable_input")
    return {"schema_version": 1, "ready": not actions, "custom_data": custom, "summary": summary,
            "warnings": warnings, "unsupported_lines": unsupported, "required_actions": list(dict.fromkeys(actions)),
            "source_files": [{k: f[k] for k in ("filename", "kind", "sha256")} for f in files],
            "coverage": {"auth_records": len(logs), "config_fields": [k for k in config if k != "note"],
                         "projected_records": eligible_count, "excluded_records": len(excluded), "projection_exclusions": excluded,
                         "config_manually_resolved": "config_resolution" in payload and payload.get("use_config") is not False,
                         "scope": "仅认证结果与三项配置的文本适配；未解析内容不代表安全。失败阈值按输入批次计数，非时间窗口。"}}
