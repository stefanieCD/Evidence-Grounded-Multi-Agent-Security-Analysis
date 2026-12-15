"""Freeze bounded same-host context from sealed Windows batches.

Primary identifiers are immutable. Additional original records carry explicit
source references; a duplicated import is never reported as a new pool event.
"""
from collections import Counter
from copy import deepcopy
import json
import re

from . import windows_case as wc
from .security import digest, make_evidence
from .windows_incidents import (_stamp, _field_guid, _group_process_keys, _process_keys,
                                _account_keys, aggregate_incidents)

MAX_SOURCES = 8
MAX_WINDOW = 3600
# The persisted run reader accepts 4 MiB. Reserve room for the live event chain
# and model outputs; manifests are counted even when selected evidence is small.
MAX_CASE_JSON_BYTES = 1536 * 1024
VERSION = "windows_context_v1"
_HEX = re.compile(r"[a-f0-9]{64}\Z")


def _validate_window(value):
    if type(value) is not int or not 1 <= value <= MAX_WINDOW:
        raise ValueError("跨案件上下文窗口应为 1—3600 秒")


def _validate_serialized_size(case):
    size = len(json.dumps(case, ensure_ascii=False, indent=2, allow_nan=False).encode("utf-8"))
    if size > MAX_CASE_JSON_BYTES:
        raise ValueError("跨案件冻结包超过 %d KiB 持久化预算；请减少来源批次数量或缩小原始批次范围后重试，证据不会被静默删减" % (MAX_CASE_JSON_BYTES // 1024))


def _primary_records(primary):
    if primary.get("schema_version") != 1 or not wc.verify_case(primary)["valid"]:
        raise ValueError("上下文必须从已校验、尚未扩展的原始案件建立")
    records = wc._selected_records(primary)
    if len({r["host"].casefold() for r in records}) != 1:
        raise ValueError("跨案件补证只允许单一主机的原始案件")
    return records


def _relation(record, anchors, window):
    """A discovery filter, separate from later task-specific read grants."""
    if record["host"].casefold() != anchors[0]["host"].casefold():
        return None, "other_host"
    stamp = _stamp(record)
    timed = [(r, _stamp(r)) for r in anchors if _stamp(r) is not None]
    if stamp is None or not timed:
        return None, "missing_absolute_time"
    close = [(r, t) for r, t in timed if abs(stamp-t) <= window]
    if not close:
        return None, "outside_window"
    own = _field_guid(record["fields"], "Process") if record.get("service") == "sysmon" else None
    for anchor, at in close:
        parent = _field_guid(anchor["fields"], "ParentProcess") if anchor.get("service") == "sysmon" else None
        if own and parent == own and record["fields"].get("EventID") == 1 and stamp <= at:
            return (0, abs(at-stamp)), None
    keys = set().union(*(_group_process_keys(r) for r, _ in close))
    keys.update(_field_guid(r["fields"], "ParentProcess") for r, _ in close if r.get("service") == "sysmon")
    keys.discard(None)
    if _process_keys(record) & keys:
        rank = 1 if record["fields"].get("EventID") == 1 else 2 if record["fields"].get("EventID") in (3, 22) else 3
        return (rank, min(abs(stamp-t) for _, t in close)), None
    accounts = set().union(*(_account_keys(r) for r, _ in close))
    if _account_keys(record) & accounts:
        return (2, min(abs(stamp-t) for _, t in close)), None
    return None, "no_strong_relation"


def _origin(source, record_id, incident_id, primary_id):
    return {"analysis_id": source["analysis_id"], "record_id": record_id,
            "filename": source["filename"], "incident_id": incident_id,
            "scope": "same_batch" if source["analysis_id"] == primary_id else "cross_batch"}


def _additional_evidence(record, origin, index):
    content = wc._record_content(record)
    content["record_id"] = record["id"] if origin["scope"] == "same_batch" else origin["analysis_id"] + ":" + record["id"]
    content["origin"] = {**deepcopy(origin), "sha256": record["sha256"]}
    item = make_evidence([{"source": "windows_context:" + origin["analysis_id"] + ":" + record["id"],
                           "kind": "windows_record", "content": content}])[0]
    item["id"] = "E%03d" % index
    return item


def _view(item, version=wc.LEGACY_PROJECTION_VERSION):
    view = wc._project(item, version)
    content = {**deepcopy(view["content"]), "origin": deepcopy(item["content"]["origin"])}
    result = make_evidence([{"source": item["source"], "kind": item["kind"], "content": content}])[0]
    result.update(id=item["id"], projection=deepcopy(view["projection"]))
    result["projection"]["version"] = "windows_context_model_v2" if version == wc.CURRENT_PROJECTION_VERSION else "windows_context_model_v1"
    return result


def _group_proof(incident):
    return {k: deepcopy(incident[k]) for k in ("id", "record_ids", "window_seconds")}


def _check_group(proof, source_case):
    manifest = {r["record_id"]: r for r in source_case["record_manifest"]}
    ids = proof["record_ids"]
    if (not isinstance(ids, list) or not 1 <= len(ids) <= 80 or len(set(ids)) != len(ids)
            or not set(ids) <= set(manifest) or ids != sorted(ids, key=lambda i: manifest[i]["line"])
            or proof["window_seconds"] != min(source_case["source"]["window_seconds"], 300)):
        raise ValueError("来源案件分组的记录清单无效")
    expected = "INC-" + digest({"version": 1, "analysis_id": source_case["source"]["analysis_id"],
        "window": proof["window_seconds"], "records": [{"id": i, "sha256": manifest[i]["sha256"]} for i in ids]})[:16]
    if proof["id"] != expected:
        raise ValueError("来源案件标识不对应记录摘要清单")


def _assemble(primary, source_cases, context):
    anchors = _primary_records(primary)
    version = wc.projection_version(primary)
    _validate_window(context["window_seconds"])
    if (context.get("version") != VERSION or context.get("scope") != "same_host"
            or not isinstance(source_cases, list) or len(source_cases) > MAX_SOURCES
            or (context.get("primary_incident_id") is not None and (not isinstance(context["primary_incident_id"], str)
                or not re.fullmatch(r"INC-[a-f0-9]{16}", context["primary_incident_id"])))):
        raise ValueError("上下文版本或来源数量无效")
    primary_id = primary["source"]["analysis_id"]
    sources, original_records = {}, {}
    for entry in source_cases:
        case = entry["case"]
        if case.get("schema_version") != 1 or not wc.verify_case(case)["valid"]:
            raise ValueError("上下文子案例未通过原文重算校验")
        if wc.projection_version(case) != version:
            raise ValueError("上下文子案例不能混用不同模型投影策略")
        ident = case["source"]["analysis_id"]
        if ident in sources:
            raise ValueError("上下文来源批次重复")
        if ident == primary_id and (case["source"] != primary["source"] or case["record_manifest"] != primary["record_manifest"]):
            raise ValueError("同批次上下文子案例与原案来源不一致")
        for proof in entry["incident_groups"]:
            _check_group(proof, case)
        groups = {p["id"]: set(p["record_ids"]) for p in entry["incident_groups"]}
        sources[ident] = (case, groups)
        original_records[ident] = {r["id"]: r for r in wc._selected_records(case)}
    evidence, views, records = deepcopy(primary["evidence"]), deepcopy(primary["model_views"]), deepcopy(anchors)
    origins = {e["id"]: {"analysis_id": primary_id, "record_id": e["content"]["record_id"],
        "sha256": e["content"]["sha256"], "filename": primary["source"]["filename"],
        "incident_id": context.get("primary_incident_id"), "scope": "primary"} for e in evidence}
    known_raw = {(r["host"].casefold(), r["sha256"]) for r in anchors}
    additions = context["additions"]
    if not isinstance(additions, list) or len(additions) > wc.MAX_RECORDS-len(evidence):
        raise ValueError("追加证据超过案件上限")
    selected, record_mapping = Counter(), {}
    for row in additions:
        sid, original = row["analysis_id"], row["record_id"]
        source, groups = sources[sid]
        record = original_records[sid][original]
        if original not in groups.get(row["incident_id"], set()):
            raise ValueError("追加原文不在其来源案件记录清单内")
        if _relation(record, anchors, context["window_seconds"])[0] is None:
            raise ValueError("追加原文不满足同主机、时间窗和强关联约束")
        key = record["host"].casefold(), record["sha256"]
        if key in known_raw:
            raise ValueError("重复导入的原始事件不能作为新增上下文")
        known_raw.add(key)
        origin = _origin(source["source"], original, row["incident_id"], primary_id)
        item = _additional_evidence(record, origin, len(evidence)+1)
        evidence.append(item)
        views.append(_view(item, version))
        origins[item["id"]] = deepcopy(item["content"]["origin"])
        combined_record = deepcopy(record)
        combined_record["id"] = item["content"]["record_id"]
        records.append(combined_record)
        record_mapping[(sid, original)] = combined_record["id"]
        selected[sid] += 1
    if any(selected[sid] != len(case["evidence"]) for sid, (case, _) in sources.items()):
        raise ValueError("上下文子案例包含没有进入冻结证据池的原文")
    if wc._size(evidence) > wc.MAX_EVIDENCE_BYTES or wc._size(views) > wc.MAX_MODEL_BYTES:
        raise ValueError("统一证据池超过原文或模型字节预算")
    if any(wc._size(e) + 2 > wc.MAX_RECORD_BYTES for e in evidence):
        raise ValueError("追加原始事件超出单条证据预算")
    external = deepcopy(primary["external_evidence"])
    for sid, (case, _) in sources.items():
        for row in case["external_evidence"]:
            item = deepcopy(row)
            item["record_id"] = record_mapping[(sid, item["record_id"])]
            item["context_analysis_id"] = sid
            external.append(item)
    derived, _, derived_coverage = wc._catalog(records, evidence, external,
                                               primary["source"]["window_seconds"], primary["source"]["threshold"])
    indicators = deepcopy(primary["indicators"])
    new_ids = {e["id"] for e in evidence[len(primary["evidence"]):]}
    omitted = 0
    for item in derived:
        if not set(item["evidence_ids"]) & new_ids:
            continue
        item = deepcopy(item)
        item["id"] = "W%03d" % (len(indicators)+1)
        item["metadata"]["context_analysis_ids"] = sorted({origins[i]["analysis_id"] for i in item["evidence_ids"]})
        if len(indicators) >= wc.MAX_INDICATORS or wc._size(indicators+[item]) > wc.MAX_CATALOG_BYTES:
            omitted += 1
        else:
            indicators.append(item)
    roles = {r: {"evidence_ids": [], "indicator_ids": []} for r in wc.ROLES}
    for item in indicators:
        roles[item["role"]]["indicator_ids"].append(item["id"])
        roles[item["role"]]["evidence_ids"].extend(item["evidence_ids"])
    for record, item in zip(records, evidence):
        roles[wc._role(record)]["evidence_ids"].append(item["id"])
    if not indicators:
        roles["windows"]["evidence_ids"] = [e["id"] for e in evidence]
    for role in roles.values():
        role["evidence_ids"] = sorted(set(role["evidence_ids"]))
    manifests = {primary_id: primary["record_manifest"]}
    for sid, (case, _) in sources.items():
        manifests[sid] = case["record_manifest"]
    manifest = []
    for sid in [primary_id] + sorted(set(manifests)-{primary_id}):
        for row in manifests[sid]:
            manifest.append({**deepcopy(row), "record_id": row["record_id"] if sid == primary_id else sid+":"+row["record_id"],
                             "analysis_id": sid, "original_record_id": row["record_id"]})
    context = deepcopy(context)
    context["evidence_origins"] = origins
    context["coverage"].update(added_records=len(additions),
        same_batch_added_records=selected[primary_id], cross_batch_added_records=sum(v for k, v in selected.items() if k != primary_id),
        unique_pool_events=len(known_raw), source_reference_records=len(manifest), pool_records=len(evidence))
    context["coverage"]["added_indicator_count"] = len(indicators)-len(primary["indicators"])
    context["coverage"]["omitted_additional_indicators"] = omitted
    selection = {**deepcopy(primary["selection"]), "strategy": "frozen_same_host_context",
        "selected_record_ids": [e["content"]["record_id"] for e in evidence], "selected_records": len(evidence),
        "total_records": len(manifest), "omitted_records": len(manifest)-len(evidence),
        "evidence_bytes": wc._size(evidence), "model_view_bytes": wc._size(views), "indicator_bytes": wc._size(indicators),
        "primary_selected_records": len(primary["evidence"]), "source_reference_records": len(manifest),
        "model_omitted_fields": dict(Counter(field for view in views for field in view["projection"]["omitted_fields"]))}
    result = {"schema_version": 2, "primary_case": deepcopy(primary), "source_cases": deepcopy(source_cases),
        "context": context, "source": {**deepcopy(primary["source"]), "derivation_version": VERSION},
        "record_manifest": manifest, "selection": selection, "evidence": evidence, "model_views": views,
        "indicators": indicators, "role_catalog": roles, "agents": deepcopy(primary["agents"]), "external_evidence": external,
        "coverage": {**deepcopy(primary["coverage"]), "context_recomputed": derived_coverage,
                     "scope": "原案及跨案件上下文在启动时冻结；来源记录引用数可包含重复导入，新增证据按同主机原文摘要去重。池内记录不等于模型已披露记录。"},
        "limitations": deepcopy(primary["limitations"]) + [
            "跨案件只使用已封存批次中的同主机、有效绝对时间和明确 GUID/账号上下文关系，不按 PID 或共同用户名猜测。",
            "原案 E/W 标识及证据字节保持不变；追加证据按来源批次和原记录标识定位，最多80条、40KiB模型投影。",
            "离线可复算入池原文、去重与统一派生；全批筛选排除统计属于宿主扫描记录，需原始来源批次才能完整重跑。",
            "来源案件分组标识与原批次记录摘要清单绑定；未随子案例携带的分组成员原文不在本包离线验证范围。"]}
    result["case_digest"] = digest(result)
    _validate_serialized_size(result)
    return result


def build_context_case(primary_case, context_sources, *, window_seconds=300, primary_incident_id=None):
    """Build one immutable context reservoir from host-owned sealed sources."""
    _validate_window(window_seconds)
    anchors = _primary_records(primary_case)
    version = wc.projection_version(primary_case)
    if not isinstance(context_sources, list) or len(context_sources) > MAX_SOURCES:
        raise ValueError("跨案件上下文最多扫描8个已封存批次")
    if primary_incident_id is not None and (not isinstance(primary_incident_id, str) or not re.fullmatch(r"INC-[a-f0-9]{16}", primary_incident_id)):
        raise ValueError("原始案件标识无效")
    primary_id = primary_case["source"]["analysis_id"]
    infos, candidates, excluded, duplicates, already = {}, [], Counter(), 0, 0
    for descriptor in context_sources:
        if not isinstance(descriptor, dict) or set(descriptor)-{"analysis", "hayabusa_job"}:
            raise ValueError("上下文来源只接受宿主已封存批次和可选引擎任务")
        analysis, job = descriptor["analysis"], descriptor.get("hayabusa_job")
        rows, _, _ = wc._validate_analysis(analysis)
        wc._external(analysis, job)
        sid = analysis["id"]
        if sid in infos:
            raise ValueError("上下文来源批次不能重复")
        if len(set(infos) | {sid, primary_id}) > MAX_SOURCES:
            raise ValueError("包含原案在内最多允许8个来源批次")
        if sid == primary_id and digest(analysis) != primary_case["source"]["analysis_digest"]:
            raise ValueError("原始批次摘要已改变")
        catalog = aggregate_incidents(analysis, job)
        groups = {i: incident for incident in catalog["incidents"] for i in incident["record_ids"]}
        infos[sid] = {"analysis": analysis, "job": job, "groups": groups, "total_records": len(rows)}
        for record in rows:
            if sid == primary_id and record["id"] in primary_case["selection"]["selected_record_ids"]:
                already += 1
                continue
            score, reason = _relation(record, anchors, window_seconds)
            if reason:
                excluded[reason] += 1
                continue
            candidates.append((score, sid, record["line"], record))
    candidates.sort(key=lambda v: (v[0], v[1], v[2]))
    evidence, views = deepcopy(primary_case["evidence"]), deepcopy(primary_case["model_views"])
    known_raw = {(r["host"].casefold(), r["sha256"]) for r in anchors}
    additions, omitted, examples = [], Counter(), []
    selected = {sid: [] for sid in infos}
    for _, sid, _, record in candidates:
        key = record["host"].casefold(), record["sha256"]
        if key in known_raw:
            duplicates += 1
            continue
        info = infos[sid]
        incident = info["groups"][record["id"]]
        origin = _origin({"analysis_id": sid, "filename": info["analysis"]["request"]["filename"]}, record["id"], incident["id"], primary_id)
        item = _additional_evidence(record, origin, len(evidence)+1)
        view = _view(item, version)
        reason = None
        if wc.critical_field_over_limit(record["fields"], version):
            reason = "critical_field_limit"
        elif wc._size(item)+2 > wc.MAX_RECORD_BYTES:
            reason = "record_bytes"
        elif len(evidence) >= wc.MAX_RECORDS:
            reason = "record_count"
        elif wc._size(evidence+[item]) > wc.MAX_EVIDENCE_BYTES or wc._size(views+[view]) > wc.MAX_MODEL_BYTES:
            reason = "context_bytes"
        if reason:
            omitted[reason] += 1
            if len(examples) < 20:
                examples.append({"analysis_id": sid, "record_id": record["id"], "reason": reason})
            continue
        known_raw.add(key)
        evidence.append(item)
        views.append(view)
        selected[sid].append(record["id"])
        additions.append({"analysis_id": sid, "record_id": record["id"], "incident_id": incident["id"]})
    source_cases, summaries = [], []
    for sid in sorted(infos):
        info = infos[sid]
        analysis, job = info["analysis"], info["job"]
        summaries.append({"analysis_id": sid, "analysis_digest": digest(analysis),
            "input_sha256": analysis["provenance"]["input_sha256"], "filename": analysis["request"]["filename"],
            "hayabusa_job_id": job["id"] if job else None, "total_records": info["total_records"],
            "selected_records": len(selected[sid]), "selected_original_record_ids": list(selected[sid])})
        if selected[sid]:
            subcase = wc.build_case(analysis, job, selected[sid], model_projection_version=version)
            if set(subcase["selection"]["selected_record_ids"]) != set(selected[sid]):
                raise ValueError("来源子案例预算与统一池选择不一致")
            proofs = {info["groups"][i]["id"]: _group_proof(info["groups"][i]) for i in selected[sid]}
            source_cases.append({"case": subcase, "incident_groups": [proofs[k] for k in sorted(proofs)]})
    context = {"version": VERSION, "scope": "same_host", "window_seconds": window_seconds, "primary_incident_id": primary_incident_id,
        "additions": additions, "source_summaries": summaries,
        "coverage": {"scanned_batches": len(infos), "scanned_source_records": sum(i["total_records"] for i in infos.values()),
            "candidate_records": len(candidates), "duplicate_records": duplicates, "already_primary_records": already,
            "excluded_by_reason": dict(excluded), "omitted_by_reason": dict(omitted), "omitted_records": sum(omitted.values()),
            "omitted_examples": examples, "scan_counts_require_original_batches": True}}
    return _assemble(primary_case, source_cases, context)


def verify_context_case(case, analysis=None, hayabusa_job=None):
    try:
        _validate_serialized_size(case)
        if type(case.get("schema_version")) is not int or case["schema_version"] != 2:
            raise ValueError("多来源案例版本无效")
        primary = case["primary_case"]
        if analysis is not None and not wc.verify_case(primary, analysis, hayabusa_job)["valid"]:
            raise ValueError("原案不对应提供的原始来源")
        context = deepcopy(case["context"])
        summaries = context["source_summaries"]
        if not isinstance(summaries, list) or len(summaries) > MAX_SOURCES or len({s["analysis_id"] for s in summaries}) != len(summaries):
            raise ValueError("扫描来源摘要清单无效")
        if len({s["analysis_id"] for s in summaries} | {primary["source"]["analysis_id"]}) > MAX_SOURCES:
            raise ValueError("包含原案在内的来源批次超出上限")
        total_selected = 0
        source_map = {s["case"]["source"]["analysis_id"]: s["case"] for s in case["source_cases"]}
        if not set(source_map) <= {s["analysis_id"] for s in summaries}:
            raise ValueError("实际入池来源缺少对应扫描摘要")
        for row in summaries:
            if (any(not isinstance(row.get(k), str) or not _HEX.fullmatch(row[k]) for k in ("analysis_digest", "input_sha256"))
                    or type(row["total_records"]) is not int or row["total_records"] < 1
                    or type(row["selected_records"]) is not int or row["selected_records"] != len(row["selected_original_record_ids"])
                    or len(set(row["selected_original_record_ids"])) != row["selected_records"]):
                raise ValueError("来源扫描计数或摘要格式无效")
            total_selected += row["selected_records"]
            if row["analysis_id"] == primary["source"]["analysis_id"]:
                if (any(row[k] != primary["source"][k] for k in ("analysis_digest", "input_sha256", "filename", "hayabusa_job_id"))
                        or row["total_records"] != len(primary["record_manifest"])):
                    raise ValueError("原始批次扫描摘要与原案来源不一致")
            if row["analysis_id"] in source_map and row["selected_records"] != len(source_map[row["analysis_id"]]["evidence"]):
                raise ValueError("入池来源摘要遗漏了实际选择的原文")
            if row["selected_records"]:
                child = source_map[row["analysis_id"]]
                if (row["analysis_digest"] != child["source"]["analysis_digest"]
                        or row["input_sha256"] != child["source"]["input_sha256"] or row["filename"] != child["source"]["filename"]
                        or row["hayabusa_job_id"] != child["source"]["hayabusa_job_id"]
                        or row["total_records"] != len(child["record_manifest"])
                        or row["selected_original_record_ids"] != child["selection"]["requested_ids"]):
                    raise ValueError("扫描摘要与实际来源子案例不一致")
        coverage = context["coverage"]
        if (coverage.get("scan_counts_require_original_batches") is not True
                or any(type(coverage[k]) is not int or coverage[k] < 0 for k in
                    ("scanned_batches", "scanned_source_records", "candidate_records", "duplicate_records", "already_primary_records", "omitted_records"))):
            raise ValueError("上下文扫描计数必须是非负整数，且注明完整批次复算边界")
        allowed_reasons = {"excluded_by_reason": {"other_host", "missing_absolute_time", "outside_window", "no_strong_relation"},
                           "omitted_by_reason": {"critical_field_limit", "record_bytes", "record_count", "context_bytes"}}
        for field, allowed in allowed_reasons.items():
            counter = coverage[field]
            if (not isinstance(counter, dict) or not set(counter) <= allowed
                    or any(type(value) is not int or value < 1 for value in counter.values())):
                raise ValueError("上下文排除及省略原因计数无效")
        expected_primary = len(primary["evidence"]) if any(s["analysis_id"] == primary["source"]["analysis_id"] for s in summaries) else 0
        if coverage["already_primary_records"] != expected_primary:
            raise ValueError("上下文重复扫描原案记录计数不一致")
        examples = coverage["omitted_examples"]
        if (not isinstance(examples, list) or len(examples) != min(20, coverage["omitted_records"])
                or any(not isinstance(row, dict) or row.get("analysis_id") not in {s["analysis_id"] for s in summaries}
                       or row.get("reason") not in coverage["omitted_by_reason"] or not isinstance(row.get("record_id"), str)
                       or not re.fullmatch(r"L[0-9]{6,}", row["record_id"]) for row in examples)):
            raise ValueError("上下文省略示例与扫描来源或计数不一致")
        if (coverage["scanned_batches"] != len(summaries) or coverage["scanned_source_records"] != sum(r["total_records"] for r in summaries)
                or coverage["candidate_records"] != total_selected+coverage["duplicate_records"]+coverage["omitted_records"]
                or coverage["omitted_records"] != sum(coverage["omitted_by_reason"].values())
                or coverage["scanned_source_records"] != coverage["already_primary_records"]+coverage["candidate_records"]+sum(coverage["excluded_by_reason"].values())):
            raise ValueError("上下文扫描、去重及排除计数不一致")
        rebuilt = _assemble(primary, case["source_cases"], context)
        if rebuilt != case:
            raise ValueError("多来源池、证据映射、目录或覆盖计数不等于原文重建结果")
        return {"valid": True, "errors": [], "note": wc.NOTE}
    except (ValueError, TypeError, KeyError, AttributeError, IndexError, RecursionError) as error:
        return {"valid": False, "errors": ["多来源案例无效："+str(error)[:180]], "note": wc.NOTE}


def verify_context_sources(case, context_sources, *, primary_analysis=None, primary_hayabusa_job=None):
    """Runtime replay against complete saved batches, including omitted rows."""
    checked = verify_context_case(case, primary_analysis, primary_hayabusa_job)
    if not checked["valid"]:
        return checked
    try:
        rebuilt = build_context_case(case["primary_case"], context_sources,
            window_seconds=case["context"]["window_seconds"], primary_incident_id=case["context"].get("primary_incident_id"))
        if rebuilt != case:
            raise ValueError("上下文池不对应完整来源批次的重新扫描结果")
    except (ValueError, TypeError, KeyError, AttributeError) as error:
        return {"valid": False, "errors": [str(error)], "note": wc.NOTE}
    return checked
