"""Server-owned Windows preparation and bounded multi-agent execution.

Only existing sealed batch IDs enter this boundary. Preparation has one run ID,
is cancellable, and never calls a model before the external worker has stopped.
"""
from copy import deepcopy
import re
import threading
import time
import uuid

from .engine import now
from .multi_agent import MultiAgentRunner
from .sources import SourceError
from . import hayabusa_adapter
from .windows_case import build_case, MAX_RECORDS, CURRENT_PROJECTION_VERSION, projection_version

ORCHESTRATION = "windows_multi_agent_v1"
IDENTIFIER = re.compile(r"[a-f0-9]{16}\Z")
REQUEST_KEYS = {"orchestration", "analysis_id", "hayabusa_mode", "hayabusa_job_id", "evidence_ids",
                "mode", "policy", "objective", "max_parallel", "max_calls", "budget_cny", "deadline_seconds",
                "adaptive", "incident_id", "continuation_run_id", "delta_source_run_id", "context_scope", "context_window_seconds", "context_analysis_ids"}
CONTEXT_KEYS = {"context_scope", "context_window_seconds", "context_analysis_ids"}
MAX_CONTEXT_SCAN = 32
MAX_CONTEXT_BATCHES = 8
OBJECTIVE = "结合 Windows/Sysmon 原始事件与已核验指标，自主分工、并行研判、交叉复核关联线索与遗漏。"


def _analysis(app, identifier):
    if not isinstance(identifier, str) or not IDENTIFIER.fullmatch(identifier):
        raise ValueError("需要有效的 Windows 日志批次标识")
    result = app.get_analysis(identifier)
    if result is None:
        raise SourceError("原始日志批次不存在", 404)
    return result


def _job(app, identifier):
    if not isinstance(identifier, str) or not IDENTIFIER.fullmatch(identifier):
        raise ValueError("需要有效的 Hayabusa 任务标识")
    return app.integrations.get(identifier)


def _continuation(app, identifier):
    """Load an auditable, immutable origin; callers cannot supply evidence grants."""
    from .security import canonical, digest, verify_bundle
    if not isinstance(identifier, str) or not IDENTIFIER.fullmatch(identifier):
        raise ValueError("需要有效的分歧来源运行标识")
    source = app.get_run(identifier)
    if source is None:
        raise SourceError("分歧来源运行不存在", 404)
    if (source.get("orchestration") != ORCHESTRATION or not source.get("finished_at")
            or source.get("status") not in ("completed", "degraded")):
        raise ValueError("只可续查已完成并封存的 Windows 调查")
    # Validate depth/bytes before recursively checking nested source proofs.
    nested, depth = source, 0
    while isinstance(nested, dict):
        depth += 1
        if depth > 2:
            raise ValueError("连续续查最多两层；请从原始案件重新发起调查")
        nested = (nested.get("collaboration", {}).get("investigation", {}).get("continuation") or {}).get("source_bundle")
    if len(canonical(source)) > 1536 * 1024:
        raise ValueError("来源审计包超过续查预算，请从原始案件重新发起调查")
    if not verify_bundle(source)["valid"]:
        raise ValueError("分歧来源运行的封存审计无效")
    investigation = source.get("collaboration", {}).get("investigation", {})
    issues = [deepcopy(q) for q in investigation.get("issues", []) if q.get("status") == "unresolved"]
    if not issues:
        raise ValueError("来源运行没有尚未解决的问题")
    case = source["windows_case"]
    analysis = _analysis(app, case["source"]["analysis_id"])
    job_id = case["source"].get("hayabusa_job_id")
    job = _job(app, job_id) if job_id else None
    parts = [case] if case.get("schema_version") == 1 else [case["primary_case"]] + [entry["case"] for entry in case["source_cases"]]
    for part in parts:
        original = _analysis(app, part["source"]["analysis_id"])
        engine_id = part["source"].get("hayabusa_job_id")
        engine = _job(app, engine_id) if engine_id else None
        if build_case(original, engine, part["selection"]["requested_ids"],
                      model_projection_version=projection_version(part)) != part:
            raise ValueError("续查来源与原始日志或 Hayabusa 封存结果不一致")
    if case.get("schema_version") == 2:
        from .windows_context import verify_context_sources
        originals = [{"analysis": _analysis(app, row["analysis_id"]),
                      "hayabusa_job": _job(app, row["hayabusa_job_id"]) if row.get("hayabusa_job_id") else None}
                     for row in case["context"]["source_summaries"]]
        if not verify_context_sources(case, originals, primary_analysis=analysis, primary_hayabusa_job=job)["valid"]:
            raise ValueError("续查上下文与完整原始来源重新检索结果不一致")
    proof = {"source_run_id": source["id"], "source_run_digest": digest(source),
             "source_case_digest": digest(case), "source_event_anchor": source["events"][-1]["hash"],
             "disclosed_evidence_ids": deepcopy(investigation["coverage"]["disclosed_evidence_ids"]),
             "issues": issues, "source_bundle": source}
    return {"case": deepcopy(case), "incident": deepcopy(investigation["incident"]),
            "analysis": analysis, "job": job, "proof": proof}


def _bind_continuation(request, source):
    """Reject mixed sources even if the UI sends optional origin selectors."""
    case, job = source["case"], source["job"]
    expected = {"analysis_id": case["source"]["analysis_id"], "adaptive": True,
                "incident_id": source["incident"]["id"], "hayabusa_mode": "reuse" if job else "skip"}
    if job:
        expected["hayabusa_job_id"] = job["id"]
    if "evidence_ids" in request or (not job and "hayabusa_job_id" in request):
        raise ValueError("分歧续查必须沿用来源证据池，不能重新选择证据或引擎")
    context = case.get("context", {})
    context_expected = {"context_scope": "same_host" if context else "incident",
                        "context_window_seconds": context.get("window_seconds", 300)}
    if "context_analysis_ids" in request or any(k in request and request[k] != v for k, v in context_expected.items()):
        raise ValueError("分歧续查沿用原冻结上下文；扩展来源请从该批次新建研判")
    if any(key in request and request[key] != value for key, value in expected.items()):
        raise ValueError("分歧续查参数与来源批次、案件或引擎不一致")
    return {**deepcopy(request), **expected}


def _reusable(app, analysis, selected_ids=None):
    """Only advertise/reuse results that rebuild against this exact batch."""
    found = []
    for row in app.integrations.list()["jobs"]:
        if (row.get("kind") != "hayabusa" or row.get("status") != "completed"
                or row.get("request", {}).get("analysis_id") != analysis["id"]):
            continue
        try:
            job = _job(app, row["id"])
            case = build_case(analysis, job, selected_ids, model_projection_version=CURRENT_PROJECTION_VERSION)
            found.append((job, case))
        except (ValueError, SourceError, KeyError, TypeError):
            continue
    return found


def _adaptive_request(request, *, preview=False):
    enabled = request.get("adaptive", "incident_id" in request or (preview and "evidence_ids" not in request))
    if type(enabled) is not bool:
        raise ValueError("adaptive 必须为布尔值")
    if "incident_id" in request and (not enabled or not isinstance(request["incident_id"], str)
                                    or not re.fullmatch(r"INC-[a-f0-9]{8,64}", request["incident_id"])):
        raise ValueError("自动案件标识无效，须从当前批次预览中选择")
    if enabled and "evidence_ids" in request:
        raise ValueError("自动案件模式与手动证据选择不能混用")
    return enabled


def _context_options(request, adaptive):
    scope = request.get("context_scope", "same_host" if adaptive else "incident")
    window = request.get("context_window_seconds", 300)
    ids = request.get("context_analysis_ids")
    if scope not in ("same_host", "incident") or (not adaptive and scope != "incident"):
        raise ValueError("同主机上下文补证仅用于自动案件研判")
    if type(window) is not int or not 1 <= window <= 3600:
        raise ValueError("上下文时间窗须为 1 至 3600 秒")
    if ids is not None and (not isinstance(ids, list) or len(ids) > MAX_CONTEXT_BATCHES - 1
            or any(not isinstance(i, str) or not IDENTIFIER.fullmatch(i) for i in ids)
            or len(set(ids)) != len(ids)):
        raise ValueError("上下文批次须为最多 7 个不重复的已保存批次标识")
    if scope == "incident" and ids:
        raise ValueError("仅本案件范围不能另选上下文批次")
    return scope, window, ids


def _context_sources(app, analysis, case, request):
    """Bound discovery, freeze snapshots, and never treat duplicate imports as context.

    These are local read-only candidates, not model grants. The context builder
    verifies each sealed batch and every original line before selecting records.
    """
    from .windows_incidents import _stamp
    from .windows_case import _validate_analysis
    scope, window, explicit = _context_options(request, True)
    search = {"scope": scope, "window_seconds": window, "max_inspected_batches": MAX_CONTEXT_SCAN,
              "max_source_batches": MAX_CONTEXT_BATCHES, "inspected_batches": 0,
              "selected_batch_ids": [], "skipped": [], "omitted_batches": 0}
    if scope == "incident":
        return [], search
    sources = [{"analysis": analysis}]
    anchors = [e["content"] for e in case["evidence"]]
    hosts = {str(r.get("host", "")).casefold() for r in anchors if r.get("host")}
    times = [_stamp(r) for r in anchors if _stamp(r) is not None]
    if not times or not hosts:
        search["skipped"].append({"reason": "主案件缺少有效主机或绝对时间，未扩展来源"})
        return sources, search
    low, high = min(times)-window, max(times)+window
    if explicit is not None:
        candidates = [i for i in explicit if i != analysis["id"]]
    else:
        paths = list((app.data_dir / "analyses").glob("*.json"))
        candidates = [p.stem for p in sorted(paths, key=lambda p: p.stat().st_mtime, reverse=True)
                      if p.stem != analysis["id"] and IDENTIFIER.fullmatch(p.stem)]
        search["omitted_batches"] = max(0, len(candidates)-MAX_CONTEXT_SCAN)
        candidates = candidates[:MAX_CONTEXT_SCAN]
    known = {(str(r.get("host", "")).casefold(), r.get("sha256")) for r in analysis["records"]}
    for index, ident in enumerate(candidates):
        if len(sources) >= MAX_CONTEXT_BATCHES:
            search["omitted_batches"] += len(candidates)-index
            break
        search["inspected_batches"] += 1
        try:
            source = _analysis(app, ident)
        except (SourceError, ValueError):
            if explicit is not None:
                raise
            search["skipped"].append({"analysis_id": ident, "reason": "来源不可读取或核验"})
            continue
        if source.get("status") != "completed" or not source.get("finished_at"):
            if explicit is not None:
                raise ValueError("指定上下文批次尚未完成，不能冻结证据来源")
            search["skipped"].append({"analysis_id": ident, "reason": "批次未完成"})
            continue
        related = [r for r in source.get("records", []) if str(r.get("host", "")).casefold() in hosts
                   and _stamp(r) is not None and low <= _stamp(r) <= high]
        if not related:
            search["skipped"].append({"analysis_id": ident, "reason": "无同主机时间窗内记录"})
            continue
        unique = {(str(r.get("host", "")).casefold(), r.get("sha256")) for r in related} - known
        # Explicit selections stay visible even if they are all duplicates;
        # the builder records their deduplication and provenance boundaries.
        if not unique and explicit is None:
            search["skipped"].append({"analysis_id": ident, "reason": "窗口内记录与已选来源重复", "duplicate_records": len(related)})
            continue
        try:
            _validate_analysis(source)
        except (ValueError, TypeError, KeyError):
            if explicit is not None:
                raise ValueError("指定上下文批次未通过原始日志校验")
            search["skipped"].append({"analysis_id": ident, "reason": "原始日志校验失败"})
            continue
        sources.append({"analysis": source})
        known.update(unique)
    search["selected_batch_ids"] = [s["analysis"]["id"] for s in sources]
    return sources, search


def _expand_context(case, incident, sources, request, primary_job=None):
    if not sources:
        return case, incident
    from .windows_context import build_context_case
    sources = [{**source, "hayabusa_job": primary_job} if source["analysis"]["id"] == case["source"]["analysis_id"] else source
               for source in sources]
    case = build_context_case(case, sources, window_seconds=request.get("context_window_seconds", 300),
                              primary_incident_id=incident["id"])
    incident = {**deepcopy(incident), "pool_record_count": len(case["evidence"]),
                "total_record_count": len(case["record_manifest"]),
                "scope": "在冻结的同主机、限定时间窗来源池内按问题补证；新增记录保留原批次与案件，未披露记录不视为已被 Agent 核查。"}
    return case, incident


def investigation_case(analysis, job=None, incident_id=None, catalog=None):
    """Freeze one deterministic incident and its bounded evidence reservoir.

    E/W identifiers are minted once for this reservoir. Initial model scope is
    a subset; later host grants never renumber already cited records.
    """
    from .windows_incidents import aggregate_incidents
    catalog = catalog if catalog is not None else aggregate_incidents(analysis, job)
    rows = catalog["incidents"]
    choices = [row for row in rows if row["id"] == incident_id] if incident_id else rows
    if not choices:
        raise ValueError("未找到可分析的自动案件，请重新预览当前批次")
    skipped, case, selected = [], None, None
    for row in choices:
        try:
            case = build_case(analysis, job, row.get("pool_record_ids", row["record_ids"]),
                              model_projection_version=CURRENT_PROJECTION_VERSION)
            selected = row
            break
        except ValueError as exc:
            if incident_id:
                raise
            skipped.append({"id": row["id"], "reason": str(exc)})
    if selected is None:
        raise ValueError("所有自动案件均超出当前证据预算，未启动模型；原始记录仍保留在批次中")
    mapping = {item["content"]["record_id"]: item["id"] for item in case["evidence"]}
    seeds = [ident for ident in selected["seed_record_ids"] if ident in mapping]
    if not seeds:
        seeds = [case["evidence"][0]["content"]["record_id"]]
    incident = {**deepcopy(selected), "seed_record_ids": seeds,
                "initial_evidence_ids": [mapping[ident] for ident in seeds],
                "pool_record_count": len(mapping), "total_record_count": catalog["total_records"],
                "omitted_pool_record_ids": [ident for ident in selected["record_ids"] if ident not in mapping],
                "skipped_higher_ranked_incidents": skipped,
                "scope": "按需补证仅查询本案件已校验的有界证据池；未收录事件和跨批次数据不自动视为已核查。"}
    return case, incident, catalog


def preview(app, analysis_id, request):
    if not isinstance(request, dict) or set(request) - ({"evidence_ids", "hayabusa_job_id", "incident_id", "adaptive", "continuation_run_id"} | CONTEXT_KEYS):
        raise ValueError("Windows 预览参数包含不支持的字段")
    if "continuation_run_id" in request:
        source = _continuation(app, request["continuation_run_id"])
        _bind_continuation({**request, "analysis_id": analysis_id}, source)
        case, incident, proof = source["case"], source["incident"], source["proof"]
        incident["original_seed_evidence_ids"] = deepcopy(incident["initial_evidence_ids"])
        incident["initial_evidence_ids"] = deepcopy(proof["disclosed_evidence_ids"])
        job = source["job"]
        return {"eligible": True, "analysis_id": analysis_id, "adaptive": True, "reasons": [],
                "incidents": {"incidents": [deepcopy(incident)], "incident_count": 1,
                              "total_records": len(case["record_manifest"])},
                "selected_incident": incident,
                "context": deepcopy(case.get("context")),
                **{key: deepcopy(case[key]) for key in ("source", "selection", "coverage", "role_catalog", "agents")},
                "indicator_count": len(case["indicators"]), "indicators": deepcopy(case["indicators"]),
                "continuation": {"source_run_id": proof["source_run_id"], "issue_count": len(proof["issues"]),
                                 "issue_ids": [q["id"] for q in proof["issues"]],
                                 "disclosed_evidence_ids": proof["disclosed_evidence_ids"]},
                "hayabusa": {"available": bool(job), "recommended_mode": "reuse" if job else "skip",
                             "jobs": [{"id": job["id"], "status": "completed", "created_at": job.get("created_at"),
                                       "coverage": case["coverage"]["hayabusa"]}] if job else []},
                "limits": {"max_records": MAX_RECORDS, **app.collaboration_status()["limits"]},
                "scope": "新建分歧续查运行，沿用原始证据编号与已披露范围；原运行及原复核意见保持封存。"}
    adaptive = _adaptive_request(request, preview=True)
    _context_options(request, adaptive)
    analysis = _analysis(app, analysis_id)
    selected = request.get("evidence_ids")
    job = _job(app, request["hayabusa_job_id"]) if "hayabusa_job_id" in request else None
    catalog, incident, discovery = None, None, None
    try:
        case = build_case(analysis, job, selected, model_projection_version=CURRENT_PROJECTION_VERSION)
        from .windows_incidents import aggregate_incidents
        catalog = aggregate_incidents(analysis, job)
        if adaptive:
            case, incident, catalog = investigation_case(analysis, job, request.get("incident_id"), catalog)
            sources, discovery = _context_sources(app, analysis, case, request)
            case, incident = _expand_context(case, incident, sources, request, job)
    except ValueError as exc:
        return {"eligible": False, "analysis_id": analysis_id, "adaptive": adaptive,
                "incidents": catalog, "selected_incident": incident, "reasons": [str(exc)]}
    reusable = _reusable(app, analysis, case["selection"]["requested_ids"] if adaptive else selected)
    engine = hayabusa_adapter.status()
    return {"eligible": True, "analysis_id": analysis_id, "reasons": [],
            "adaptive": adaptive, "incidents": catalog, "selected_incident": incident,
            "context": deepcopy(case.get("context")), "context_search": discovery,
            **{key: deepcopy(case[key]) for key in ("source", "selection", "coverage", "role_catalog", "agents")},
            "indicator_count": len(case["indicators"]), "indicators": deepcopy(case["indicators"]),
            "hayabusa": {"available": engine["available"], "reason": engine.get("reason", engine.get("error")),
                "recommended_mode": "auto" if engine["available"] or reusable else "skip",
                "jobs": [{"id": item[0]["id"], "created_at": item[0]["created_at"], "status": "completed",
                          "coverage": item[1]["coverage"]["hayabusa"]} for item in reusable]},
            "limits": {"max_records": MAX_RECORDS, **app.collaboration_status()["limits"]},
            "scope": case["coverage"]["scope"] + " 自动案件的初始投影与补证池分别计数；本预览不启动引擎或模型。"}


def start(app, request, *, run_id=None):
    from .server import unsealed_audit
    if not isinstance(request, dict) or set(request) - REQUEST_KEYS or request.get("orchestration") != ORCHESTRATION:
        raise ValueError("Windows 协作参数包含不支持的字段")
    delta = None
    if "delta_source_run_id" in request:
        from .windows_delta import prepare
        if "continuation_run_id" in request or "evidence_ids" in request:
            raise ValueError("实时增量不能混用分歧续查或手动证据选择")
        delta = prepare(app, request["delta_source_run_id"], request.get("context_analysis_ids"))
        if not delta["eligible"]:
            return {"id": None, "skipped": True, "reason": delta["reason"], "new_evidence_ids": []}
        primary = delta["case"]["source"]
        job_id = primary.get("hayabusa_job_id")
        expected = {"analysis_id": primary["analysis_id"], "adaptive": True,
                    "incident_id": delta["incident"]["id"], "hayabusa_mode": "reuse" if job_id else "skip"}
        if job_id:
            expected["hayabusa_job_id"] = job_id
        if any(k in request and request[k] != v for k, v in expected.items()):
            raise ValueError("实时增量参数与已封存来源案件不一致")
        request = {**deepcopy(request), **expected}
    continuation = _continuation(app, request["continuation_run_id"]) if "continuation_run_id" in request else None
    if continuation:
        request = _bind_continuation(request, continuation)
    strategy = request.get("hayabusa_mode", "auto")
    if strategy not in ("auto", "run", "reuse", "skip"):
        raise ValueError("hayabusa_mode 应为 auto、run、reuse 或 skip")
    if (strategy == "reuse") != ("hayabusa_job_id" in request):
        raise ValueError("仅 reuse 模式必须指定 hayabusa_job_id")
    analysis = _analysis(app, request.get("analysis_id"))
    adaptive = _adaptive_request(request)
    if not continuation and not delta:
        _context_options(request, adaptive)
    selected = deepcopy(request.get("evidence_ids"))
    # Validate input and explicit references before occupying a slot or funds.
    specified = _job(app, request["hayabusa_job_id"]) if strategy == "reuse" else None
    case_policy = projection_version((continuation or delta)["case"]) if continuation or delta else CURRENT_PROJECTION_VERSION
    build_case(analysis, specified, selected, model_projection_version=case_policy)
    config = deepcopy(request)
    context_sources, context_search = [], None
    if adaptive and not continuation and not delta:
        initial_case, incident, _ = investigation_case(analysis, specified, request.get("incident_id"))
        config["incident_id"] = incident["id"]
        context_sources, context_search = _context_sources(app, analysis, initial_case, request)
        _expand_context(initial_case, incident, context_sources, request, specified)
    config.setdefault("objective", OBJECTIVE)
    if run_id is not None and (not isinstance(run_id, str) or not IDENTIFIER.fullmatch(run_id)):
        raise ValueError("内部预留运行标识无效")
    rid, meter = run_id or uuid.uuid4().hex[:16], None
    cancel = threading.Event()
    with app.lock:
        if rid in app.active_runners or app.get_run(rid) is not None:
            raise ValueError("预留运行已经存在，拒绝重复执行或覆盖")
        if app.active >= 2:
            raise ValueError("最多同时运行两个任务，请等待当前任务完成")
        settings = deepcopy(app.settings)
        pending = MultiAgentRunner(rid, config, settings, app.update, cancel)
        pending.r.update(orchestration=ORCHESTRATION, projection_mode="windows_case_v1",
            scenario="windows_case", scenario_name="Windows / Sysmon 案件协作", status="preparing",
            nodes=[], edges=[], limitations=["正在核验批次及准备外部引擎；尚未开始模型协作。"],
            preparation={"status": "preparing", "started_at": now(), "analysis_id": analysis["id"],
                         "filename": analysis["request"]["filename"], "hayabusa_mode": strategy,
                         "hayabusa_job_id": specified["id"] if specified else None,
                         "context_search": deepcopy(context_search), "stages": []})
        if pending.mode == "api":
            from .runtime_budget import RunBudget
            meter = RunBudget(app.integrations, rid, settings,
                              pending.r["execution_limits"]["budget_cny"], pending.max_calls)
            settings.update(_call_observer=meter, _budget_summary=meter.summary)
        try:
            app.update(pending.r, force=True)
        except Exception:
            if meter:
                meter.close()
            raise
        app.active_runners[rid] = pending
        app.active += 1

    def stage(name, message, job_id=None):
        with pending.lock:
            prep = pending.r["preparation"]
            row = {"stage": name, "message": message, "created_at": now()}
            if job_id:
                row["hayabusa_job_id"] = job_id
                prep["hayabusa_job_id"] = job_id
            prep["stages"].append(row)
            app.update(pending.snapshot(), force=True)

    def check_cancel():
        if cancel.is_set():
            raise InterruptedError("任务已取消")

    def work():
        runner, child_id, child_thread = pending, None, None
        def stop_child():
            if child_thread and child_thread.is_alive():
                try:
                    app.integrations.cancel(child_id)
                except (SourceError, OSError):
                    pass
                child_thread.join()
        try:
            check_cancel()
            stage("source_verified", "原始 Windows/Sysmon 批次已核验，本地规则按完整记录重新计算")
            job = specified
            if strategy == "auto":
                candidates = _reusable(app, analysis, selected)
                job = candidates[0][0] if candidates else None
            check_cancel()
            if strategy in ("run", "auto") and job is None:
                stage("hayabusa_starting", "正在启动固定版本 Hayabusa，扫描本批全部 Windows 事件")
                from .integrations import IntegrationBusy
                # Model workers can run concurrently while the external engine
                # has one slot. Queue only a typed slot conflict, never retry an
                # ambiguous job submission or a model call. No cross-manager
                # locks are held while waiting or invoking create().
                engine_wait_deadline = time.monotonic() + 180
                queued = False
                while True:
                    check_cancel()
                    try:
                        job = app.integrations.create({"kind": "hayabusa", "analysis_id": analysis["id"]})
                        break
                    except IntegrationBusy:
                        if not queued:
                            stage("hayabusa_queued", "等待其他引擎任务释放扫描槽位；本案件尚未调用模型")
                            queued = True
                        if time.monotonic() >= engine_wait_deadline:
                            raise ValueError("等待 Hayabusa 扫描槽位超过 180 秒；尚未调用模型") from None
                        cancel.wait(.15)
                child_id = job["id"]
                with app.integrations.lock:
                    entry = app.integrations.active.get(child_id)
                    child_thread = entry["thread"] if entry else None
                stage("hayabusa_running", "Hayabusa 已启动，等待扫描与精确事件映射", child_id)
                last_progress = None
                while True:
                    if cancel.is_set():
                        try:
                            app.integrations.cancel(child_id)
                        except SourceError:
                            pass
                        if child_thread:
                            child_thread.join()
                        check_cancel()
                    job = app.integrations.get(child_id)
                    progress = job.get("progress", {})
                    current = (progress.get("stage"), progress.get("message"))
                    if current != last_progress and len(pending.r["preparation"]["stages"]) < 100:
                        stage("hayabusa_progress", str(progress.get("message", "Hayabusa 处理中"))[:500], child_id)
                        last_progress = current
                    if job.get("finished_at"):
                        break
                    cancel.wait(.15)
                if child_thread:
                    child_thread.join()
                if job.get("status") != "completed":
                    raise ValueError("Hayabusa 未完成；未启动模型分析。请查看关联引擎任务的错误及部分结果。")
                stage("hayabusa_completed", "Hayabusa 扫描已完成，核验输出封存及原始事件映射", child_id)
            elif job is not None:
                stage("hayabusa_reused", "复用同一批次已完成且通过核验的 Hayabusa 结果", job["id"])
            else:
                stage("hayabusa_skipped", "按所选模式仅运行本地规则与关联分析，未运行 Hayabusa")
            check_cancel()
            case = build_case(analysis, job, selected, model_projection_version=case_policy)
            incident = None
            if delta:
                case, incident = deepcopy(delta["case"]), deepcopy(delta["incident"])
                stage("live_delta_verified", "已核验来源运行及所有原始批次；仅追加 %d 条新事件，跳过原规划与分析" % len(delta["new_evidence_ids"]))
            elif continuation:
                case, incident = deepcopy(continuation["case"]), deepcopy(continuation["incident"])
                stage("continuation_verified", "已核验来源运行及原始记录；创建新运行继续处理 %d 项分歧，沿用 %d 条已披露证据" % (
                    len(continuation["proof"]["issues"]), len(continuation["proof"]["disclosed_evidence_ids"])))
            elif adaptive:
                case, incident, catalog = investigation_case(analysis, job, config["incident_id"])
                stage("incident_aggregated", "自动聚合为 %d 个案件；当前案件 %d 条，初始模型证据 %d 条，补证池 %d 条" % (
                    len(catalog["incidents"]), incident["record_count"], len(incident["initial_evidence_ids"]), incident["pool_record_count"]))
                case, incident = _expand_context(case, incident, context_sources, config, job)
                if context_sources:
                    stage("context_frozen", "已核验并冻结 %d 个来源批次，补证池共 %d 条去重记录；Agent 仅按问题取得授权记录" % (
                        len(context_sources), len(case["evidence"])))
            stage("case_built", "全批检测完成，已生成有界模型证据及各角色指标目录", job["id"] if job else None)
            check_cancel()
            from .windows_multi_agent import WindowsMultiAgentRunner
            if delta:
                from .windows_delta import DeltaWindowsRunner
                runner = DeltaWindowsRunner(rid, config, delta, settings, app.update, cancel)
            elif adaptive:
                from .windows_adaptive import AdaptiveWindowsRunner
                runner = AdaptiveWindowsRunner(rid, config, case, settings, app.update, cancel, incident=incident,
                    continuation=deepcopy(continuation["proof"]) if continuation else None)
            else:
                runner = WindowsMultiAgentRunner(rid, config, case, settings, app.update, cancel)
            runner.r["created_at"] = pending.r["created_at"]
            runner.r["preparation"] = deepcopy(pending.r["preparation"])
            runner.r["preparation"].update(status="completed", finished_at=now())
            with app.lock:
                app.active_runners[rid] = runner
            app.update(runner.snapshot(), force=True)
            app.update(runner.execute(), force=True)
        except Exception as exc:
            # A terminal UI snapshot must never precede shutdown of the child
            # engine, including failures writing a preparation checkpoint.
            stop_child()
            # Cancellation never fabricates a sealed model workflow that did
            # not start. Preserve preparation progress for diagnosis/recovery.
            result = runner.snapshot()
            cancelled = isinstance(exc, InterruptedError) or cancel.is_set()
            result.update(status="cancelled" if cancelled else "failed", finished_at=now(),
                summary="已取消 Windows 协作，保留实际准备进度。" if cancelled else
                    ("Windows 协作未完成：" + str(exc)[:350] if isinstance(exc, (ValueError, SourceError)) else
                     "Windows 协作异常终止；请检查关联引擎任务或存储状态。"))
            result["preparation"].update(status=result["status"], finished_at=now())
            result["audit"] = unsealed_audit(result, "准备或执行异常终止，审计未封存；未补造完成事件")
            if meter:
                result["collaboration"]["usage"] = meter.summary()
            try:
                app.update(result, force=True)
            except OSError:
                pass
        finally:
            # Do not release reservations or the application slot while our
            # own external worker may still be active, even on storage errors.
            stop_child()
            if meter:
                try:
                    meter.close()
                except Exception:
                    app.integrations.budget_error = "运行费用结算未能保存；已停用后续付费任务，请检查存储及原台账。"
            with app.lock:
                app.active_runners.pop(rid, None)
                app.active -= 1
                app.checkpoint_times.pop(rid, None)
                app.checkpoint_manifest.discard(rid)

    try:
        threading.Thread(target=work, daemon=True).start()
    except Exception:
        if meter:
            meter.close()
        with app.lock:
            app.active_runners.pop(rid, None)
            app.active -= 1
        raise
    return {"id": rid}
