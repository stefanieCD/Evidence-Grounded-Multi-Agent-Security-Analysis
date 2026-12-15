"""Build bounded, replayable Windows review cases from sealed local artifacts.

Batch detections are never trusted as facts: raw records are reparsed and the
bundled Sigma, time-window and ProcessGuid logic is rerun. Hayabusa witnesses
mean only that a sealed external result reported an exactly mapped alert; they
do not prove the rule is correct or authenticate the original machine.
"""
from collections import Counter
from copy import deepcopy
import hashlib
import json
import re

from . import batch, detection, hayabusa_adapter as hayabusa, windows_events
from .integrations import verify_job
from .security import canonical, digest, make_evidence

SCHEMA_VERSION = 1
MAX_RECORDS = 80
MAX_RECORD_BYTES = 128 * 1024
MAX_EVIDENCE_BYTES = 1024 * 1024
MAX_MODEL_BYTES = 40 * 1024
MAX_INDICATORS = 100
MAX_CATALOG_BYTES = 28 * 1024
MAX_EXTERNAL_ROWS = 100
LEGACY_PROJECTION_VERSION = "windows_model_v1"
CURRENT_PROJECTION_VERSION = "windows_model_v2"
_COMMAND_LINE_LIMITS = {LEGACY_PROJECTION_VERSION: 4096, CURRENT_PROJECTION_VERSION: 8192}
ROLES = ("windows", "process", "network", "correlator")
SOURCE_URL = "https://github.com/SigmaHQ/sigma"
LOCAL_SOURCE = "agentguard/windows_events.py"
LEVELS = {"critical": 5, "high": 4, "medium": 3, "low": 2, "informational": 1}
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_UUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\Z")
_HAY_FIELDS = ("Timestamp", "RuleTitle", "Level", "Computer", "Channel", "EventID",
               "Provider", "RecordID", "RuleID", "RuleFile", "RuleAuthor")
_MODEL_FIELDS = frozenset("EventID Provider_Name Channel EventRecordID Image ParentImage CommandLine ParentCommandLine "
    "ProcessGuid ProcessGUID ParentProcessGuid ParentProcessGUID SourceProcessGuid SourceProcessGUID TargetProcessGuid TargetProcessGUID "
    "ProcessId ParentProcessId SourceProcessId TargetProcessId SourceImage TargetImage User IntegrityLevel Hashes "
    "DestinationIp DestinationPort DestinationHostname SourceIp SourcePort Protocol Initiated QueryName QueryStatus "
    "TargetFilename TargetObject Details GrantedAccess CallTrace SubjectUserName SubjectDomainName SubjectUserSid "
    "TargetUserName TargetDomainName TargetUserSid TargetSid MemberSid MemberName IpAddress IpPort LogonType "
    "AuthenticationPackageName Status SubStatus ServiceName ServiceFileName ObjectName AccessMask UtcTime".split())
NOTE = ("所选原文及本地固定规则可离线复算；外部引擎只保留精确映射的待核查线索。"
        "摘要不证明原始日志真实或整包未被重新计算替换；来源包/可信锚点需独立保存。")


def _sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _size(value):
    return len(canonical(value))


def _level(value):
    return value.lower() if isinstance(value, str) and value.lower() in LEVELS else "informational"


def _role(record):
    if record.get("service") == "sysmon":
        return "network" if record["fields"].get("EventID") in (3, 22) else "process"
    return "windows"


def _record_content(record):
    return {"record_id": record["id"], **{key: deepcopy(record.get(key, "")) for key in
            ("line", "raw", "sha256", "product", "service", "category", "host", "timestamp", "timestamp_iso", "fields", "message", "kind")}}


def _evidence(records):
    return make_evidence([{"source": "windows_case:" + r["id"], "kind": "windows_record", "content": _record_content(r)} for r in records])


def command_line_limit(version):
    if not isinstance(version, str) or version not in _COMMAND_LINE_LIMITS:
        raise ValueError("Windows 模型投影策略版本无效")
    return _COMMAND_LINE_LIMITS[version]


def projection_version(case):
    """Old frozen cases omit the policy field and must rebuild as v1 exactly."""
    version = case["source"].get("model_projection_version", LEGACY_PROJECTION_VERSION)
    command_line_limit(version)
    return version


def critical_field_over_limit(fields, version):
    maximum = command_line_limit(version)
    return any(isinstance(fields.get(key), str) and len(fields[key]) > maximum
               for key in ("CommandLine", "ParentCommandLine"))


def _project(item, version=LEGACY_PROJECTION_VERSION):
    command_maximum = command_line_limit(version)
    original = item["content"]
    fields, omitted = {}, ["raw", "message", "sha256"]
    for key, value in original["fields"].items():
        maximum = command_maximum if key in ("CommandLine", "ParentCommandLine") else 512 if key == "CallTrace" else 2048
        if key not in _MODEL_FIELDS or isinstance(value, str) and len(value) > maximum:
            omitted.append("fields." + key)
        else:
            fields[key] = deepcopy(value)
    content = {key: deepcopy(original[key]) for key in ("record_id", "line", "host", "timestamp", "timestamp_iso", "service", "category")}
    content.update(fields=fields, omitted_fields=sorted(omitted))
    view = make_evidence([{"source": item["source"], "kind": "windows_record", "content": content}])[0]
    view["id"] = item["id"]
    view["projection"] = {"version": version, "original_digest": item["digest"],
                          "original_record_digest": digest(item), "omitted_fields": sorted(omitted)}
    return view


def model_views(case):
    """Return the already bound, explicitly reduced model input, never raw text."""
    return deepcopy(case["model_views"])


def _validate_analysis(analysis):
    if (not isinstance(analysis, dict) or analysis.get("status") != "completed"
            or type(analysis.get("schema_version")) is not int or not batch.verify_analysis(analysis)["valid"]):
        raise ValueError("Windows 协作只接受完整完成且审计有效的日志批次")
    request = batch.validate_request({**analysis["request"], "text": analysis["input_text"]})
    parse_format = "windows_event" if request["format"] == "windows_xml" else request["format"]
    records, blank, unparsed = [], [], []
    for number, raw in enumerate(analysis["input_text"].splitlines(), 1):
        if not raw.strip():
            blank.append(number)
            continue
        try:
            records.append(batch._parse(raw, number, parse_format))
        except ValueError:
            unparsed.append(number)
    # verify_analysis checks each claimed record, but does not prove no parsed
    # record was removed from a freshly resealed bundle. Reparse every line.
    if records != analysis["records"]:
        raise ValueError("批次记录清单不等于原始输入的完整重新解析结果")
    if not records or any(r["product"] != "windows" for r in records):
        raise ValueError("请选择含有效记录的纯 Windows/Sysmon 批次")
    return records, request, {"total_lines": len(analysis["input_text"].splitlines()),
                             "blank_lines": len(blank), "unparsed_lines": len(unparsed),
                             "unparsed_line_ids": unparsed}


def _derive(records, window_seconds, threshold):
    findings, rules = detection.detect(records)
    correlations, coverage = windows_events.correlate(records, window_seconds, threshold)
    entities = windows_events.entities(records)
    return findings, correlations, entities, {"rules": rules, "correlation": coverage,
        "rule_event_pairs": sum(len(d["evidence_ids"]) for d in findings),
        "correlations": len(correlations), "relations": len(entities["edges"]),
        "process_chains": sum(len(p["evidence_ids"]) >= 2 for p in entities["processes"]),
        "omitted_processes": entities["omitted_processes"], "omitted_relations": entities["omitted_edges"]}


def _rule_url(value, filename):
    prefix = hayabusa.RULES_SOURCE + "/blob/" + hayabusa.RULES_COMMIT + "/"
    fallback = hayabusa.RULES_SOURCE + "/tree/" + hayabusa.RULES_COMMIT
    if value == fallback:
        return fallback
    if (isinstance(value, str) and value.startswith(prefix) and len(value) < 1200
            and isinstance(filename, str) and value.endswith("/" + filename)
            and not any(part in ("..", ".") for part in value[len(prefix):].split("/"))):
        return value
    raise ValueError("Hayabusa 规则来源不是固定版本的官方规则仓库")


def _external(analysis, job):
    if job is None:
        return [], None, {"available": False, "total_rows": 0, "exact_rows": 0, "unmapped_rows": 0, "unsupported_rows": 0}
    if (not isinstance(job, dict) or job.get("kind") != "hayabusa" or job.get("status") != "completed"
            or type(job.get("schema_version")) is not int or not verify_job(job)["valid"]):
        raise ValueError("Hayabusa 结果必须为已完成且审计有效的固定引擎任务")
    result, source = job["result"], job["result"]["source"]
    if (job["request"].get("analysis_id") != analysis["id"] or source.get("analysis_id") != analysis["id"]
            or source.get("analysis_digest") != digest(analysis)
            or source.get("input_sha256") != analysis["provenance"]["input_sha256"]
            or source.get("format") != analysis["request"]["format"]
            or source.get("original_records") != analysis["records"]
            or source.get("import_adapter") != analysis["provenance"].get("import_adapter")):
        raise ValueError("Hayabusa 任务与所选原始批次的标识、摘要或记录不一致")
    engine = result.get("engine", {})
    if (engine.get("version") != hayabusa.VERSION or engine.get("commit") != hayabusa.COMMIT
            or engine.get("rules_commit") != hayabusa.RULES_COMMIT or engine.get("returncode") != 0):
        raise ValueError("Hayabusa 引擎或规则版本不符合已固定版本")
    projected, mapping = hayabusa.project(analysis)
    text = "".join(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n" for row in projected)
    if result.get("projection", {}).get("mapping") != mapping or result["projection"].get("sha256") != _sha(text):
        raise ValueError("Hayabusa 投影未对应原始记录的完整重新派生结果")
    rows, unsupported, exact, unmapped = [], 0, 0, 0
    for index, claimed in enumerate(result["detections"], 1):
        raw = claimed["raw"]
        rebuilt = hayabusa.map_rows([raw], mapping)[0]
        for key in ("rule_id", "title", "level", "author", "evidence_ids", "line_ids", "mapping_status"):
            if claimed.get(key) != rebuilt.get(key):
                raise ValueError("Hayabusa 告警字段或引用不对应其原始输出行")
        if rebuilt["mapping_status"] != "exact":
            unmapped += 1
            continue
        exact += 1
        if (not isinstance(raw.get("RuleID"), str) or not _UUID.fullmatch(raw["RuleID"])
                or not isinstance(raw.get("RuleTitle"), str) or not 1 <= len(raw["RuleTitle"]) <= 500
                or any(isinstance(raw.get(k), str) and len(raw[k]) > 1000 for k in _HAY_FIELDS)):
            unsupported += 1
            continue
        rows.append({"row_number": index, "record_id": rebuilt["evidence_ids"][0],
            "raw": {key: deepcopy(raw.get(key)) for key in _HAY_FIELDS}, "raw_digest": digest(raw),
            "source_url": _rule_url(claimed.get("source_url"), raw.get("RuleFile"))})
    reference = {"job_id": job["id"], "job_digest": digest(job), "engine_version": hayabusa.VERSION,
                 "engine_commit": hayabusa.COMMIT, "rules_commit": hayabusa.RULES_COMMIT,
                 "source_url": hayabusa.SOURCE, "rules_source_url": hayabusa.RULES_SOURCE,
                 "engine_license": "AGPL-3.0", "rules_license": "DRL-1.1"}
    return rows, reference, {"available": True, "total_rows": len(result["detections"]),
                            "exact_rows": exact, "unmapped_rows": unmapped, "unsupported_rows": unsupported}


def _catalog(records, evidence, external, window_seconds, threshold):
    local, correlations, entities, coverage = _derive(records, window_seconds, threshold)
    mapping = {e["content"]["record_id"]: e["id"] for e in evidence}
    known = {r["id"]: r for r in records}
    candidates = []
    def add(role, engine, rule_id, title, severity, ids, summary, url, metadata):
        candidates.append({"role": role, "roles": [role], "type": engine, "engine": engine,
            "rule_id": rule_id, "title": title, "severity": _level(severity),
            "evidence_ids": [mapping[i] for i in ids], "summary": summary,
            "source_url": url, "source": {"engine": engine, "url": url}, "metadata": metadata})
    for item in local:
        add(_role(known[item["evidence_ids"][0]]), "sigma", item["rule_id"], item["title"], item["severity"],
            item["evidence_ids"], "所选原始事件命中固定 Sigma 规则；该线索需人工核查，不证明入侵。", item["source_url"],
            {"author": item["author"], "license": item["license"], "tags": item["tags"], "match_count": len(item["evidence_ids"])})
    for item in correlations:
        add("correlator", "correlation", item["rule_id"], item["title"], item["severity"], item["evidence_ids"],
            item["description"], LOCAL_SOURCE, {k: deepcopy(item[k]) for k in ("group", "window_seconds", "start", "end", "match_count", "scope")})
    titles = {"parent_process": "Sysmon 父子进程关系", "process_access": "Sysmon 进程访问关系",
              "network_connection": "Sysmon 进程网络连接", "dns_query": "Sysmon 进程 DNS 查询", "file_event": "Sysmon 进程文件事件"}
    for item in entities["edges"]:
        role = "network" if item["kind"] in ("network_connection", "dns_query") else "process"
        add(role, "relation", item["kind"], titles[item["kind"]], "informational", item["evidence_ids"],
            "原始 Sysmon 事件中观察到该关系；以同主机 ProcessGuid 关联，不按 PID 推测，不表示恶意。", LOCAL_SOURCE,
            {k: deepcopy(item[k]) for k in ("source", "target", "kind")})
    for process in entities["processes"]:
        if len(process["evidence_ids"]) >= 2:
            add("correlator", "relation", "process_activity_chain", "同主机 ProcessGuid 多事件关联", "informational",
                process["evidence_ids"], "这些所选原始事件涉及同一主机上的同一 ProcessGuid；包括直接活动或对该进程的引用，不能据此推断因果关系或恶意。",
                LOCAL_SOURCE, {"host": process["host"], "process_guid": process["process_guid"],
                    "creation_observed": process["creation_observed"], "match_count": len(process["evidence_ids"]),
                    "scope": "仅所选事件的同主机 GUID 关联；未声称覆盖该进程的完整生命周期。"})
    for row in external:
        raw = row["raw"]
        add(_role(known[row["record_id"]]), "hayabusa", raw["RuleID"], "Hayabusa 线索：" + raw["RuleTitle"],
            raw["Level"], [row["record_id"]], "已封存的 Hayabusa 输出报告此线索，并精确映射到该原始事件；映射一致不证明规则判定正确。",
            row["source_url"], {"row_number": row["row_number"], "raw_digest": row["raw_digest"],
                "author": raw.get("RuleAuthor"), "license": "DRL-1.1", "mapping_status": "exact"})
    candidates.sort(key=lambda item: (-LEVELS[item["severity"]], item["engine"], item["rule_id"], item["evidence_ids"]))
    # Retain a real representative of each engine/role before severity filling.
    # A flood of alerts must not hide all informational context relationships.
    representatives, remainder, seen = [], [], set()
    for item in candidates:
        key = (item["engine"], item["role"])
        if key not in seen:
            representatives.append(item)
            seen.add(key)
        else:
            remainder.append(item)
    engine_order = {"sigma": 0, "correlation": 1, "relation": 2, "hayabusa": 3}
    representatives.sort(key=lambda item: (engine_order[item["engine"]], ROLES.index(item["role"])))
    accepted, oversized, omitted_engines, omitted_examples = [], 0, Counter(), []
    for item in representatives + remainder:
        value = {"id": "W%03d" % (len(accepted) + 1), **item}
        if len(accepted) >= MAX_INDICATORS or _size(accepted + [value]) > MAX_CATALOG_BYTES:
            oversized += 1
            omitted_engines[item["engine"]] += 1
            if len(omitted_examples) < 20:
                omitted_examples.append({k: deepcopy(item[k]) for k in ("engine", "role", "rule_id", "evidence_ids")})
        else:
            accepted.append(value)
    catalog = {role: {"evidence_ids": [], "indicator_ids": []} for role in ROLES}
    for item in accepted:
        entry = catalog[item["role"]]
        entry["indicator_ids"].append(item["id"])
        entry["evidence_ids"].extend(item["evidence_ids"])
    # Records without hits remain reviewable, but are never promoted to a
    # finding that claims an absence of compromise.
    for r in records:
        catalog[_role(r)]["evidence_ids"].append(mapping[r["id"]])
    if not accepted:
        catalog["windows"]["evidence_ids"] = list(mapping.values())
    for entry in catalog.values():
        entry["evidence_ids"] = sorted(set(entry["evidence_ids"]))
    coverage.update(indicators_before_limit=len(candidates), selected_indicators=len(accepted),
                    omitted_indicators=oversized, engine_counts=dict(Counter(v["engine"] for v in accepted)),
                    omitted_by_engine=dict(omitted_engines), omitted_indicator_examples=omitted_examples,
                    indicator_selection="每个真实存在的引擎/角色优先保留代表指标，再按严重级别填充；信息性关系不等于异常。")
    return accepted, catalog, coverage


def build_case(analysis, hayabusa_job=None, selected_ids=None, *, model_projection_version=LEGACY_PROJECTION_VERSION):
    """Validate sources and return a reproducible, bounded review case.

    selected_ids contains original L identifiers. Omitted or oversized records
    are disclosed; they are never silently truncated and never sent to models.
    """
    command_maximum = command_line_limit(model_projection_version)
    try:
        records, request, line_coverage = _validate_analysis(analysis)
        external, hay_source, hay_coverage = _external(analysis, hayabusa_job)
    except (KeyError, TypeError, AttributeError, IndexError, OverflowError, RecursionError) as exc:
        raise ValueError("Windows 来源结构无效：" + type(exc).__name__) from None
    local, correlations, entities, full_coverage = _derive(records, request["window_seconds"], request["threshold"])
    known = {r["id"]: r for r in records}
    if selected_ids is not None and (not isinstance(selected_ids, list) or not 1 <= len(selected_ids) <= MAX_RECORDS
            or any(not isinstance(i, str) or i not in known for i in selected_ids) or len(selected_ids) != len(set(selected_ids))):
        raise ValueError("请选择最多80个不同的原始 Windows L 记录标识")
    score = Counter()
    for item in local + correlations:
        for ident in item["evidence_ids"]:
            score[ident] = max(score[ident], LEVELS[_level(item["severity"])])
    for row in external:
        score[row["record_id"]] = max(score[row["record_id"]], LEVELS[_level(row["raw"]["Level"])])
    for edge in entities["edges"]:
        for ident in edge["evidence_ids"]:
            score[ident] = max(score[ident], 1)
    ranked = sorted(records, key=lambda r: (-score[r["id"]], r["line"]))
    context_groups, representatives = [], []
    if selected_ids is None:
        groups = {}
        for r in ranked:
            groups.setdefault((_role(r), r["fields"].get("EventID")), r)
        # At most three real event types per role; nothing creates absent roles.
        for role in ("network", "windows", "process"):
            rows = sorted((r for (kind, _), r in groups.items() if kind == role),
                          key=lambda r: (-score[r["id"]], r["line"]))[:3]
            representatives.extend(r["id"] for r in rows)
        for item in correlations[:2]:
            context_groups.append({"kind": "time_window", "key": item["rule_id"], "record_ids": list(item["evidence_ids"])})
        # Neighbours use same-host ProcessGuid, never matching PIDs alone.
        anchors = list(dict.fromkeys(representatives + [r["id"] for r in ranked[:3]]))
        for ident in anchors:
            linked = [p for p in entities["processes"] if ident in p["evidence_ids"] and len(p["evidence_ids"]) >= 2]
            linked.sort(key=lambda p: (not p["creation_observed"], p["id"]))
            for process in linked[:1]:
                others = [known[i] for i in process["evidence_ids"] if i != ident]
                others.sort(key=lambda r: (r["fields"].get("EventID") != 1, -score[r["id"]], r["line"]))
                context_groups.append({"kind": "process_guid", "key": process["host"] + "/" + process["process_guid"],
                    "record_ids": [ident] + [r["id"] for r in others[:2]],
                    "source_related_records": len(process["evidence_ids"]),
                    "note": "优先保留真实关联近邻，不代表完整进程生命周期。"})
            if len(context_groups) >= 10:
                break
        priority = list(dict.fromkeys(representatives + [i for group in context_groups for i in group["record_ids"]] + [r["id"] for r in ranked]))
        ordered = [known[i] for i in priority]
    else:
        ordered = [known[i] for i in selected_ids]
    chosen, oversized, byte_omitted, count_omitted, critical_omitted = [], [], [], [], []
    raw_bytes = model_bytes = 2
    for r in ordered:
        item = _evidence([r])[0]
        item_bytes, view_bytes = _size(item), _size(_project(item, model_projection_version))
        comma = int(bool(chosen))
        if critical_field_over_limit(r["fields"], model_projection_version):
            critical_omitted.append(r["id"])
        elif item_bytes + 2 > MAX_RECORD_BYTES:
            oversized.append(r["id"])
        elif len(chosen) >= MAX_RECORDS:
            count_omitted.append(r["id"])
        elif raw_bytes + item_bytes + comma > MAX_EVIDENCE_BYTES or model_bytes + view_bytes + comma > MAX_MODEL_BYTES:
            byte_omitted.append(r["id"])
        else:
            chosen.append(r)
            raw_bytes += item_bytes + comma
            model_bytes += view_bytes + comma
    if not chosen:
        raise ValueError("没有记录能完整进入模型证据预算；请缩小单条原始事件后重新导入，系统不会截断原文")
    chosen.sort(key=lambda r: r["line"])
    evidence = _evidence(chosen)
    views = [_project(item, model_projection_version) for item in evidence]
    chosen_ids = {r["id"] for r in chosen}
    for group in context_groups:
        group["selected_record_ids"] = [i for i in group["record_ids"] if i in chosen_ids]
        group["complete"] = len(group["selected_record_ids"]) == len(group["record_ids"])
    selected_external = sorted((r for r in external if r["record_id"] in chosen_ids),
                               key=lambda r: (-LEVELS[_level(r["raw"]["Level"])], r["row_number"]))
    selected_external_count = len(selected_external)
    selected_external = selected_external[:MAX_EXTERNAL_ROWS]
    indicators, roles, selected_coverage = _catalog(chosen, evidence, selected_external,
                                                   request["window_seconds"], request["threshold"])
    manifest = [{"record_id": r["id"], "line": r["line"], "sha256": r["sha256"]} for r in records]
    source = {"analysis_id": analysis["id"], "analysis_digest": digest(analysis),
              "analysis_anchor": analysis["events"][-1]["hash"], "input_sha256": analysis["provenance"]["input_sha256"],
              "filename": request["filename"], "format": request["format"],
              "window_seconds": request["window_seconds"], "threshold": request["threshold"],
              "rule_catalog_digest": digest(detection.rules()), "derivation_version": "windows_case_v1",
              "hayabusa": hay_source, "hayabusa_job_id": hay_source["job_id"] if hay_source else None}
    result = {"schema_version": SCHEMA_VERSION, "source": source, "record_manifest": manifest,
              "selection": {"strategy": "explicit" if selected_ids is not None else "representative_context_then_severity",
                "requested_ids": deepcopy(selected_ids), "selected_record_ids": [r["id"] for r in chosen],
                "representative_record_ids": representatives, "context_groups": context_groups,
                "context_completeness": "complete 表示列明的小组全部入选；ProcessGuid 近邻组不是完整生命周期，未入选原文仍留在来源批次。",
                "total_records": len(records), "selected_records": len(chosen), "omitted_records": len(records)-len(chosen),
                "oversized_record_ids": oversized, "byte_budget_omitted_ids": byte_omitted,
                "critical_field_omitted_ids": critical_omitted,
                "record_limit_omitted_ids": count_omitted, "unrequested_records": len(records)-len(ordered),
                "max_records": MAX_RECORDS, "max_record_bytes": MAX_RECORD_BYTES, "max_evidence_bytes": MAX_EVIDENCE_BYTES,
                "evidence_bytes": _size(evidence), "max_model_bytes": MAX_MODEL_BYTES, "model_view_bytes": _size(views),
                "model_omitted_fields": dict(Counter(field for view in views for field in view["projection"]["omitted_fields"])),
                "max_indicators": MAX_INDICATORS, "max_catalog_bytes": MAX_CATALOG_BYTES,
                "indicator_bytes": _size(indicators)},
              "evidence": evidence, "model_views": views, "indicators": indicators, "role_catalog": roles,
              "agents": [{"id": role, "kind": "coordinator" if role in ("planner", "critic") else "worker"}
                         for role in ("planner", *ROLES, "critic")],
              "external_evidence": selected_external,
              "coverage": {"input": line_coverage, "full_recomputed": full_coverage,
                  "selected_recomputed": selected_coverage, "hayabusa": {**hay_coverage,
                    "selected_exact_rows_before_limit": selected_external_count,
                    "selected_witness_rows": len(selected_external), "omitted_selected_rows": selected_external_count-len(selected_external)},
                  "scope": "全批固定规则统计和精选模型证据分别计算。模型只分析所选完整事件；未选取、超限、未解析及未映射记录均不等于安全。"},
              "limitations": [NOTE, "本模块不执行命令、不访问网络、不自动处置。日志中的命令行、URL、备注均为非可信证据。",
                  "固定 Sigma 与关联规则由本机原文复算；Hayabusa 线索的封存与映射不等同重跑外部规则或证明攻击成立。",
                  "Windows 原始 XML 如存在仍保留在来源批次；本案例仅携带所选事件的完整规范化原始行和来源摘要。"]}
    if model_projection_version != LEGACY_PROJECTION_VERSION:
        result["source"]["model_projection_version"] = model_projection_version
        result["selection"]["max_command_line_chars"] = command_maximum
    result["case_digest"] = digest(result)
    return result


def _selected_records(case):
    parse_format = "windows_event" if case["source"]["format"] == "windows_xml" else case["source"]["format"]
    records = []
    for index, item in enumerate(case["evidence"], 1):
        content = item["content"]
        r = batch._parse(content["raw"], content["line"], parse_format)
        expected = _evidence([r])[0]
        expected["id"] = "E%03d" % index
        if item != expected:
            raise ValueError("Windows 证据字段、污染标记或引用不对应完整原文")
        if r["product"] != "windows":
            raise ValueError("Windows 案例含非 Windows 记录")
        records.append(r)
    return records


def verify_case(case, analysis=None, hayabusa_job=None):
    """Verify selected raw evidence and derivations; optional sources rebuild all.

    Offline verification cannot authenticate a new self-consistently rewritten
    case or rerun the external Hayabusa engine. That boundary stays explicit.
    """
    if isinstance(case, dict) and type(case.get("schema_version")) is int and case["schema_version"] == 2:
        from .windows_context import verify_context_case
        return verify_context_case(case, analysis, hayabusa_job)
    errors = []
    try:
        if not isinstance(case, dict) or type(case.get("schema_version")) is not int or case["schema_version"] != SCHEMA_VERSION:
            raise ValueError("Windows 案例 schema_version 无效")
        if case.get("case_digest") != digest({k: v for k, v in case.items() if k != "case_digest"}):
            errors.append("Windows 案例摘要不一致")
        source, selection = case["source"], case["selection"]
        version = projection_version(case)
        if (version != LEGACY_PROJECTION_VERSION
                and selection.get("max_command_line_chars") != command_line_limit(version)):
            raise ValueError("关键命令行投影上限与封存策略不一致")
        if source["derivation_version"] != "windows_case_v1" or source["rule_catalog_digest"] != digest(detection.rules()):
            raise ValueError("本地派生实现或固定规则目录版本不一致")
        if any(not isinstance(source.get(k), str) or not _HASH.fullmatch(source[k]) for k in ("analysis_digest", "analysis_anchor", "input_sha256")):
            raise ValueError("来源摘要无效")
        if type(source["window_seconds"]) is not int or not 1 <= source["window_seconds"] <= 86400 or type(source["threshold"]) is not int or not 2 <= source["threshold"] <= 1000:
            raise ValueError("关联窗口或阈值无效")
        records = _selected_records(case)
        if not 1 <= len(records) <= MAX_RECORDS or _size(case["evidence"]) > MAX_EVIDENCE_BYTES or any(_size(_evidence([r])) > MAX_RECORD_BYTES for r in records):
            raise ValueError("Windows 案例证据超出模型预算")
        if (case["model_views"] != [_project(item, version) for item in case["evidence"]]
                or _size(case["model_views"]) > MAX_MODEL_BYTES
                or selection["model_view_bytes"] != _size(case["model_views"])):
            raise ValueError("Windows 模型投影、被省略字段或上下文预算不一致")
        if any(critical_field_over_limit(r["fields"], version) for r in records):
            raise ValueError("关键命令行字段超限，不能静默截断后进入模型")
        if records != sorted(records, key=lambda r: r["line"]) or len({r["id"] for r in records}) != len(records):
            raise ValueError("精选原始记录重复或顺序无效")
        manifest = case["record_manifest"]
        if not isinstance(manifest, list) or not len(records) <= len(manifest) <= batch.MAX_LINES:
            raise ValueError("完整记录摘要清单无效")
        known = {}
        for row in manifest:
            if (set(row) != {"record_id", "line", "sha256"} or type(row["line"]) is not int or row["line"] < 1
                    or row["record_id"] != "L%06d" % row["line"] or row["record_id"] in known
                    or not isinstance(row["sha256"], str) or not _HASH.fullmatch(row["sha256"])):
                raise ValueError("完整记录摘要清单标识、计数或摘要无效")
            known[row["record_id"]] = row
        if any(known.get(r["id"]) != {"record_id": r["id"], "line": r["line"], "sha256": r["sha256"]} for r in records):
            raise ValueError("精选原文不在完整来源摘要清单中")
        if (selection["selected_record_ids"] != [r["id"] for r in records]
                or selection["selected_records"] != len(records) or selection["total_records"] != len(manifest)
                or selection["omitted_records"] != len(manifest)-len(records)
                or selection["evidence_bytes"] != _size(case["evidence"]) or selection["indicator_bytes"] != _size(case["indicators"])):
            raise ValueError("精选/遗漏计数或字节统计不一致")
        external = case["external_evidence"]
        if not isinstance(external, list) or len(external) > MAX_EXTERNAL_ROWS or external and source["hayabusa"] is None:
            raise ValueError("外部线索数量或来源无效")
        if source["hayabusa"] is not None:
            ref = source["hayabusa"]
            if ref["engine_version"] != hayabusa.VERSION or ref["engine_commit"] != hayabusa.COMMIT or ref["rules_commit"] != hayabusa.RULES_COMMIT:
                raise ValueError("外部引擎固定版本不一致")
        manifest_positions = {row["record_id"]: i for i, row in enumerate(manifest, 1)}
        record_map = {r["id"]: r for r in records}
        for row in external:
            r = record_map[row["record_id"]]
            raw = row["raw"]
            mapping = [{"projection_record_id": manifest_positions[r["id"]], "evidence_id": r["id"],
                "line": r["line"], "host": r["host"], "channel": r["fields"]["Channel"],
                "event_id": r["fields"]["EventID"], "provider": r["fields"]["Provider_Name"], "timestamp": r["timestamp_iso"]}]
            if hayabusa.map_rows([raw], mapping)[0]["mapping_status"] != "exact":
                raise ValueError("外部线索未精确映射到精选原文")
            if not _UUID.fullmatch(raw["RuleID"]) or not _HASH.fullmatch(row["raw_digest"]) or not isinstance(raw["RuleTitle"], str) or not 1 <= len(raw["RuleTitle"]) <= 500:
                raise ValueError("外部线索标识无效")
            _rule_url(row["source_url"], raw["RuleFile"])
        indicators, roles, selected_coverage = _catalog(records, case["evidence"], external, source["window_seconds"], source["threshold"])
        if case["indicators"] != indicators or case["role_catalog"] != roles or case["coverage"]["selected_recomputed"] != selected_coverage:
            errors.append("指标、角色权限或覆盖率不等于精选原文的重新派生结果")
        if analysis is not None:
            expected = build_case(analysis, hayabusa_job, selection["requested_ids"], model_projection_version=version)
            if case != expected:
                errors.append("Windows 案例不对应提供的完整来源重建结果")
        elif hayabusa_job is not None:
            raise ValueError("校验外部任务时必须同时提供来源批次")
    except (ValueError, TypeError, KeyError, AttributeError, IndexError, OverflowError, RecursionError) as exc:
        errors.append("Windows 案例无效：" + str(exc)[:180])
    return {"valid": not errors, "errors": errors, "note": NOTE}


def verify_windows_finding(finding, case, *, validated=False):
    if not isinstance(finding, dict) or not isinstance(finding.get("indicator_id"), str):
        return False, "Windows 候选必须引用宿主生成的 indicator_id"
    if not validated and not verify_case(case)["valid"]:
        return False, "Windows 案例未通过原文与派生校验"
    indicator = next((i for i in case["indicators"] if i["id"] == finding["indicator_id"]), None)
    ids = finding.get("evidence_ids")
    if (indicator is None or not isinstance(ids, list) or any(not isinstance(i, str) for i in ids)
            or len(ids) != len(set(ids)) or set(ids) != set(indicator["evidence_ids"])):
        return False, "候选指标不存在或未完整引用指标要求的原始证据"
    return True, "所选原文、固定指标与直接引用一致；告警或关系需人工核查"


def normalize_windows_finding(finding, case, *, validated=False):
    valid, reason = verify_windows_finding(finding, case, validated=validated)
    if not valid:
        raise ValueError(reason)
    item = next(i for i in case["indicators"] if i["id"] == finding["indicator_id"])
    return {"rule": "windows_indicator", "indicator_id": item["id"], "title": item["title"],
            "severity": item["severity"], "summary": item["summary"],
            "suggestion": "结合原始主机、时间、账号及合法业务核查该线索；本系统不自动执行处置。",
            "evidence_ids": list(item["evidence_ids"]), "engine": item["engine"], "rule_id": item["rule_id"],
            "source_url": item["source_url"], "metadata": deepcopy(item["metadata"])}
