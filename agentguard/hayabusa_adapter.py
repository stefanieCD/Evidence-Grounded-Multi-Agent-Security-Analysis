"""Execute the pinned, unchanged Hayabusa CLI on sealed Windows evidence.

No shell, event command execution, automatic response, or arbitrary CLI flags.
RecordNumber is an adapter sequence, explicitly mapped to the original record.
"""
import hashlib
from datetime import datetime
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import tempfile
import time

from .security import digest

VERSION = "4.2.0"
COMMIT = "daa14e355b2858bc6b5c40ac592ee246c7a3f79f"
RULES_COMMIT = "e9a98d49313eed67fe1a2c21c0b108e04fdebe66"
SOURCE = "https://github.com/Yamato-Security/hayabusa"
RULES_SOURCE = "https://github.com/Yamato-Security/hayabusa-rules"
ASSETS = {
    "mac-aarch64": "b488486561a8ab73ca753f330d997853eb9f5d0563a9e8bfeada4571c4b3c828",
    "mac-x64": "7981c6e74c2f2540b7fe3924da7ecc1762ed7293d9362f3a114669c9b19893dc",
    "win-x64": "e8e49805bf94f5feb425cffae904f526257c1b6bf8dedfa07c28e9aa585a387b",
    "win-aarch64": "ecee914101ae281ba4aae0c48925a1ada19211b82bf0c9334e5d391446d59bf2",
    "lin-x64-gnu": "955d483adf2e952cdeed06a4057b81acd11dd8c208e18f1f5c8eb37cc09b6d1c",
    "lin-aarch64-gnu": "d67d79e3ac22201e59bc3d47611fa4560ccfcba4527b0b9cf38ce8e96d4d0ec2",
}
MAX_OUTPUT = 32 * 1024 * 1024


def platform_id():
    machine = platform.machine().lower()
    arch = "aarch64" if machine in ("arm64", "aarch64") else "x64" if machine in ("x86_64", "amd64") else "unsupported"
    system = platform.system()
    return {"Darwin": "mac-" + arch, "Windows": "win-" + arch, "Linux": "lin-" + arch + "-gnu"}.get(system, "unsupported")


def home():
    root = Path(__file__).resolve().parents[1]
    return Path(os.environ.get("AGENTGUARD_TOOLS_DIR", str((root if root.is_dir() else Path.cwd()) / ".tools"))).resolve() / "hayabusa"


def file_sha(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def status(verify_files=False):
    result = {"available": False, "version": VERSION, "commit": COMMIT,
              "rules_commit": RULES_COMMIT, "source_url": SOURCE,
              "license": "AGPL-3.0 (engine); DRL-1.1 (rules)",
              "setup_command": "python3 scripts/setup_hayabusa.py", "reason": None}
    try:
        manifest = json.loads((home() / "manifest.json").read_text(encoding="utf-8"))
        target = platform_id()
        if not isinstance(manifest, dict) or manifest.get("version") != VERSION or manifest.get("platform") != target or manifest.get("archive_sha256") != ASSETS.get(target):
            raise ValueError("安装版本或平台摘要不符")
        directory = home() / VERSION
        name = "hayabusa-" + VERSION + "-" + target + (".exe" if os.name == "nt" else "")
        files = manifest["files"]
        if not isinstance(files, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in files.items()):
            raise ValueError("文件清单格式无效")
        if name not in files or not (directory / name).is_file():
            raise ValueError("缺少固定版本程序")
        if verify_files:
            actual = {p.relative_to(directory).as_posix() for p in directory.rglob("*") if p.is_file()}
            if actual != set(files):
                raise ValueError("运行目录文件清单发生变化，请重新安装")
            for rel, expected in files.items():
                path = directory / rel
                if path.is_symlink() or not path.resolve().is_relative_to(directory.resolve()) or file_sha(path) != expected:
                    raise ValueError("运行文件校验失败，请重新安装")
        result.update(available=True, archive_sha256=manifest["archive_sha256"],
                      files_digest=digest(files), rule_files=sum(k.endswith((".yml", ".yaml")) and k.startswith("rules/") for k in files),
                      binary_sha256=files[name])
    except (OSError, ValueError, KeyError, TypeError) as exc:
        result["reason"] = "Hayabusa 运行环境未就绪：" + (str(exc)[:120] if isinstance(exc, ValueError) else "请运行固定版本安装脚本")
    return result


def project(analysis):
    from .batch import verify_analysis
    if analysis.get("status") != "completed" or not verify_analysis(analysis).get("valid"):
        raise ValueError("Hayabusa 只接受完成且通过完整性校验的批次")
    records = analysis.get("records", [])
    if not records or len(records) > 10000 or any(r.get("product") != "windows" for r in records):
        raise ValueError("请选择最多 10000 条记录的纯 Windows 事件批次")
    rows, mapping = [], []
    for index, record in enumerate(records, 1):
        fields = dict(record["fields"])
        event_id, channel, provider = fields["EventID"], fields["Channel"], fields["Provider_Name"]
        timestamp = record.get("timestamp_iso")
        if not timestamp:
            raise ValueError("Windows 事件缺少有效时间，不能进行可追溯对照")
        fields.update(EventID=event_id, Channel=channel, Hostname=record["host"],
                      SourceName=provider, RecordNumber=index)
        fields["@timestamp"] = timestamp
        rows.append(fields)
        mapping.append({"projection_record_id": index, "evidence_id": record["id"], "line": record["line"],
                        "original_record_id": record["fields"].get("EventRecordID"), "host": record["host"],
                        "channel": channel, "event_id": event_id, "provider": provider,
                        "timestamp": timestamp, "raw_sha256": record["sha256"], "projection_sha256": digest(fields)})
    return rows, mapping


def map_rows(rows, mapping, rule_paths=None):
    known = {m["projection_record_id"]: m for m in mapping}
    paths = rule_paths or {}
    detections = []
    for row in rows:
        identifier = row.get("RecordID")
        match = known.get(identifier) if type(identifier) is int else None
        try:
            same_time = bool(match and datetime.fromisoformat(row.get("Timestamp", "").replace("Z", "+00:00")) == datetime.fromisoformat(match["timestamp"].replace("Z", "+00:00")))
        except (ValueError, TypeError, AttributeError):
            same_time = False
        valid = bool(match and row.get("Computer") == match["host"] and row.get("Channel") == match["channel"]
                     and row.get("EventID") == match["event_id"] and row.get("Provider") == match["provider"] and same_time)
        rel = paths.get(row.get("RuleFile"))
        source_url = RULES_SOURCE + "/blob/" + RULES_COMMIT + "/" + rel if rel else RULES_SOURCE + "/tree/" + RULES_COMMIT
        detections.append({"rule_id": row.get("RuleID"), "title": row.get("RuleTitle"), "level": row.get("Level"),
                           "author": row.get("RuleAuthor"), "source_url": source_url, "license": "DRL-1.1",
                           "evidence_ids": [match["evidence_id"]] if valid else [], "line_ids": [match["line"]] if valid else [],
                           "mapping_status": "exact" if valid else "unmapped", "raw": row})
    return detections


def comparison(analysis, detections):
    own = {(d["rule_id"], eid) for d in analysis["detections"] for eid in d["evidence_ids"] if d.get("rule_id")}
    external = {(d["rule_id"], eid) for d in detections for eid in d["evidence_ids"] if d.get("rule_id")}
    lines = {r["id"]: r["line"] for r in analysis["records"]}
    def items(values):
        return [{"rule_id": rule, "evidence_id": eid, "line": lines[eid]} for rule, eid in sorted(values)]
    return {"shared_rule_event_pairs": items(own & external), "only_agentguard": items(own - external),
            "only_hayabusa": items(external - own),
            "scope": "按规则 UUID 与原文证据 ID 的交集对齐；不同 UUID 的同类语义告警不合并。规则集规模和版本不同，差异不是误报、漏报或准确率。仅比较成功映射的单事件命中；未映射及聚合行单独保留。"}


def run(analysis, cancelled=None, callback=None):
    cancelled = cancelled or (lambda: False)
    callback = callback or (lambda value: None)
    engine = status(verify_files=True)
    if not engine["available"]:
        raise ValueError(engine["reason"])
    projected, mapping = project(analysis)
    directory = home() / VERSION
    target = platform_id()
    executable = directory / ("hayabusa-" + VERSION + "-" + target + (".exe" if os.name == "nt" else ""))
    rule_paths = {}
    for path in (directory / "rules").rglob("*.yml"):
        # Ambiguous file basenames must not receive a guessed source URL.
        if path.name in rule_paths:
            rule_paths[path.name] = None
        else:
            rule_paths[path.name] = path.relative_to(directory / "rules").as_posix()
    text = "".join(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n" for row in projected)
    if len(text.encode()) > 8 * 1024 * 1024:
        raise ValueError("投影后的 Windows 输入超过 8 MiB")
    callback({"stage": "engine", "message": "正在运行 Hayabusa 官方 CLI", "completed": 0, "total": len(mapping)})
    with tempfile.TemporaryDirectory(prefix="agentguard-hayabusa-") as temporary:
        working = Path(temporary)
        input_file, output_file = working / "events.jsonl", working / "detections.jsonl"
        input_file.write_text(text, encoding="utf-8")
        args = [str(executable), "dfir-timeline", "-f", str(input_file), "-J", "-w", "-r", str(directory / "rules"),
                "-c", str(directory / "rules/config"), "--threads", "2", "-t", "jsonl", "-o", str(output_file),
                "-p", "super-verbose", "-b", "-F", "-O", "-K", "-N", "-q", "-Q"]
        environment = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "LANG") if k in os.environ}
        started = time.monotonic()
        with (working / "engine.log").open("wb") as console:
            process = subprocess.Popen(args, cwd=working, env=environment, stdin=subprocess.DEVNULL, stdout=console, stderr=subprocess.STDOUT)
            try:
                while process.poll() is None:
                    if cancelled():
                        raise InterruptedError("Hayabusa 分析已取消")
                    if time.monotonic() - started > 120:
                        raise TimeoutError("Hayabusa 超过 120 秒运行限制")
                    if any(p.exists() and p.stat().st_size > MAX_OUTPUT for p in (output_file, working / "engine.log")):
                        raise ValueError("Hayabusa 输出超过 32 MiB 上限")
                    time.sleep(0.05)
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=3)
        console_text = re.sub(r"\x1b\[[0-9;]*m", "", (working / "engine.log").read_text(encoding="utf-8", errors="replace"))
        console_text = console_text.replace(str(working), "<temporary>").replace(str(directory), "<hayabusa>")
        if process.returncode != 0:
            raise ValueError("Hayabusa 引擎失败，退出码 %s：%s" % (process.returncode, console_text[-1200:]))
        if not output_file.exists():
            raise ValueError("Hayabusa 未生成结果；不能当作零告警")
        if output_file.stat().st_size > MAX_OUTPUT:
            raise ValueError("Hayabusa 输出超过 32 MiB 上限")
        rows = []
        for line in output_file.read_text(encoding="utf-8").splitlines():
            if line.strip():
                value = json.loads(line)
                if not isinstance(value, dict) or len(rows) >= 10000:
                    raise ValueError("Hayabusa 输出行格式或数量超出限制")
                value["EvtxFile"] = "adapter/events.jsonl"
                rows.append(value)
    detections = map_rows(rows, mapping, rule_paths)
    mapped = sum(d["mapping_status"] == "exact" for d in detections)
    count = re.search(r"Total detection rules:\s*([0-9,]+)", console_text)
    engine.update(enabled_rules=int(count.group(1).replace(",", "")) if count else None, console=console_text[-16000:],
                  elapsed_seconds=round(time.monotonic() - started, 4), returncode=0)
    callback({"stage": "mapping", "message": "官方引擎完成，已回溯到原始证据", "completed": len(mapping), "total": len(mapping)})
    return {"kind": "hayabusa", "schema_version": 1, "engine": engine, "detections": detections,
            "comparison": comparison(analysis, detections),
            "coverage": {"input_windows_records": len(mapping), "matched_rows": len(rows), "mapped_rows": mapped, "unmapped_rows": len(rows) - mapped},
            "source": {"analysis_id": analysis["id"], "analysis_digest": digest(analysis), "input_sha256": analysis["provenance"]["input_sha256"],
                       "format": analysis["request"]["format"], "import_adapter": analysis["provenance"].get("import_adapter"),
                       "original_records": analysis["records"], "agentguard_detections": analysis["detections"]},
            "projection": {"schema": "hayabusa-flat-jsonl-v1", "sha256": hashlib.sha256(text.encode()).hexdigest(), "mapping": mapping,
                           "note": "RecordNumber 使用适配器连续编号，仅用于映射；original_record_id 保留原 EventRecordID。JSONL 原文保留于 source.original_records；XML 原文与位置映射保留于 source.import_adapter，原始证据未改写。"},
            "limitations": ["引擎读取规范化 Windows 事件 JSONL；本入口不直接解析 EVTX。", "告警是待核查线索，不证明攻击成立。规则默认排除 deprecated、unsupported、noisy 与官方排除表；完整加载情况见引擎输出。", "公开捕获日志的本机回放不等同 Windows 主机现场验收。"]}
