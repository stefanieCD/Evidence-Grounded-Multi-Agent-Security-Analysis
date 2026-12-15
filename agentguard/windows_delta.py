"""Incremental, source-bound Windows review when later batches arrive.

Every update is a fresh sealed run. Previous results are references/opinions,
never imported findings or recursive authority. The source run and raw batches
are verified online; an exported update verifies its own raw case and records
the digest needed to independently retrieve/verify the previous run.
"""
from copy import deepcopy
import re

from .security import digest, verify_bundle
from .windows_case import build_case, ROLES, projection_version
from .windows_context import build_context_case, verify_context_sources
from .windows_context_flow import context_summary, request_provenance
from .windows_incidents import build_relation_witness, select_related
from .windows_adaptive import AdaptiveWindowsRunner, KINDS
from .windows_multi_agent import WindowsMultiAgentRunner


def record_key(item):
    from .sources import SourceManager
    row = item["content"]
    return row["host"].casefold() + ":" + SourceManager._event_key(row["raw"])


def _verified_source(app, identifier):
    from .windows_runtime import _analysis, _job, IDENTIFIER, ORCHESTRATION
    if not isinstance(identifier, str) or not IDENTIFIER.fullmatch(identifier):
        raise ValueError("实时续查需要有效的来源运行标识")
    source = app.get_run(identifier)
    if (not source or source.get("orchestration") != ORCHESTRATION or not source.get("finished_at")
            or source.get("status") not in ("completed", "degraded") or not verify_bundle(source)["valid"]):
        raise ValueError("实时续查来源必须是已完成且审计有效的 Windows 案件")
    investigation = source.get("collaboration", {}).get("investigation")
    if not isinstance(investigation, dict):
        raise ValueError("实时续查须绑定已聚合的自动案件")
    case = source["windows_case"]
    primary = case.get("primary_case", case)
    analysis = _analysis(app, primary["source"]["analysis_id"])
    jid = primary["source"].get("hayabusa_job_id")
    job = _job(app, jid) if jid else None
    if build_case(analysis, job, primary["selection"]["requested_ids"],
                  model_projection_version=projection_version(primary)) != primary:
        raise ValueError("实时续查原案件与完整原始日志或引擎结果不一致")
    sources = [{"analysis": analysis, "hayabusa_job": job}]
    if case.get("context"):
        sources = [{"analysis": _analysis(app, row["analysis_id"]),
                    "hayabusa_job": _job(app, row["hayabusa_job_id"]) if row.get("hayabusa_job_id") else None}
                   for row in case["context"]["source_summaries"]]
        if not verify_context_sources(case, sources, primary_analysis=analysis, primary_hayabusa_job=job)["valid"]:
            raise ValueError("实时续查上下文与原始来源重新检索结果不一致")
    return source, primary, sources


def prepare(app, source_run_id, analysis_ids):
    """Read-only preflight; duplicates/unrelated data never enter a model slot."""
    from .windows_runtime import _analysis, IDENTIFIER
    if (not isinstance(analysis_ids, list) or not 1 <= len(analysis_ids) <= 7
            or len(set(analysis_ids)) != len(analysis_ids)
            or any(not isinstance(i, str) or not IDENTIFIER.fullmatch(i) for i in analysis_ids)):
        raise ValueError("实时增量来源须为 1 至 7 个不重复的已保存日志批次")
    source, primary, sources = _verified_source(app, source_run_id)
    old_case = source["windows_case"]
    known_sources = {s["analysis"]["id"] for s in sources}
    previous_source_ids = sorted(known_sources)
    previous_records = {}
    for descriptor in sources:
        for record in descriptor["analysis"]["records"]:
            previous_records.setdefault(record_key({"content": record}), []).append(
                (descriptor["analysis"]["id"], record))
    for ident in analysis_ids:
        incoming = _analysis(app, ident)
        if ident not in known_sources:
            sources.append({"analysis": incoming})
            known_sources.add(ident)
    if len(sources) > 8:
        raise ValueError("该案件已达到八个来源批次的冻结上限；保留来源，需另建案件扩大范围")
    incident = deepcopy(source["collaboration"]["investigation"]["incident"])
    window = old_case.get("context", {}).get("window_seconds", 300)
    case = build_context_case(primary, sources, window_seconds=window, primary_incident_id=incident["id"])
    old_by_key = {record_key(e): e for e in old_case["evidence"]}
    current_by_key = {record_key(e): e for e in case["evidence"]}
    if not set(old_by_key) <= set(current_by_key):
        raise ValueError("新增来源超过证据池预算并挤出了原记录；停止自动续查，不能静默遗失已审阅证据")
    current_manifest = {(r["analysis_id"], r["original_record_id"]) for r in case["record_manifest"]}
    added, seen_new, known_evidence, historical_ids = [], set(), {}, {}
    for e in case["evidence"]:
        key = record_key(e)
        if key in previous_records:
            # Rolling sources contain old events again. Context de-duplication
            # may select a newer source and omit the old source's subcase from
            # its manifest. Prefer a retained manifest; otherwise carry a small
            # independently verifiable historical subcase, never just trust a
            # claimed hash from a now-absent manifest.
            sid, original = min(previous_records[key], key=lambda item:
                ((item[0], item[1]["id"]) not in current_manifest, item[0], item[1]["id"]))
            known_evidence[e["id"]] = {"analysis_id": sid, "record_id": original["id"], "sha256": original["sha256"],
                "raw": original["raw"] if original["raw"] != e["content"]["raw"] else None}
            if (sid, original["id"]) not in current_manifest:
                historical_ids.setdefault(sid, set()).add(original["id"])
        elif key not in seen_new:
            added.append(e["id"])
            seen_new.add(key)
    # A newly imported duplicate or unrelated host/window does not warrant
    # another review. The scheduler still records that arrival as processed.
    if not added:
        return {"eligible": False, "reason": "未发现与案件有关且尚未分析的新原始事件；不调用模型",
                "new_evidence_ids": [], "new_record_keys": [], "source_run_id": source_run_id}
    mapping = {old["id"]: current_by_key[record_key(old)]["id"] for old in old_case["evidence"]}
    previous = source["collaboration"]["investigation"]
    prior_issues = []
    for item in previous.get("live_delta", {}).get("prior_issues", []):
        prior_issues.append({**deepcopy(item), "anchor_ids": [mapping[i] for i in item["anchor_ids"]]})
    for issue in previous.get("issues", []):
        item = {"source_issue_id": issue.get("source_issue_id", issue["id"]), "kind": issue["kind"],
            "anchor_ids": [mapping[i] for i in issue["anchor_ids"]],
            "status": issue["status"], "review": deepcopy(issue["review"]),
            "source_run_id": source_run_id, "source_evidence_ids": list(issue.get("evidence_ids", []))}
        key = (item["kind"], tuple(item["anchor_ids"]))
        prior_issues = [q for q in prior_issues if (q["kind"], tuple(q["anchor_ids"])) != key]
        prior_issues.append(item)
    if len(prior_issues) > 32:
        raise ValueError("跨轮问题索引达到 32 项上限；保留历史，停止自动扩展")
    prior_findings = [{"source_finding_id": f.get("id", "F%03d" % index), "title": f.get("title"),
                      "evidence_ids": [mapping[i] for i in f.get("evidence_ids", []) if i in mapping],
                      "finding_digest": digest(f)} for index, f in enumerate(source.get("findings", [])[:12], 1)]
    proof = {"schema_version": 1, "source_run_id": source_run_id, "source_run_digest": digest(source),
        "source_event_anchor": source["events"][-1]["hash"], "source_case_digest": digest(old_case),
        "source_case_id": old_case["case_digest"], "source_incident_id": incident["id"],
        "previous_record_keys": sorted(old_by_key),
        "previous_source_ids": previous_source_ids,
        "known_evidence": known_evidence,
        "source_disclosed_evidence_ids": list(previous["coverage"]["disclosed_evidence_ids"]),
        "old_to_new": mapping, "new_evidence_ids": added,
        "new_record_keys": [record_key(e) for e in case["evidence"] if e["id"] in added],
        "new_analysis_ids": list(analysis_ids), "retained_source_ids": sorted(known_sources),
        "prior_issues": prior_issues, "prior_findings": prior_findings,
        "prior_status": "unverified_historical_opinions",
        "source_verification": "runtime_verified_original_run_and_batches",
        "offline_scope": "本包校验本轮原文、增量授权和复核；上一轮完整结论须另取 source_run_id 对应审计包并核对 source_run_digest。"}
    if historical_ids:
        by_id = {entry["analysis"]["id"]: entry for entry in sources}
        historical = [build_case(by_id[sid]["analysis"], by_id[sid].get("hayabusa_job"), sorted(ids),
                                model_projection_version=projection_version(primary))
                      for sid, ids in sorted(historical_ids.items())]
        from .windows_case import _size
        if _size(historical) > 2 * 1024 * 1024:
            raise ValueError("历史去重证明超过 2 MiB 上限；保留原始批次，停止自动续查")
        proof["historical_source_cases"] = historical
    proof["proof_digest"] = digest(proof)
    incident.update(pool_record_count=len(case["evidence"]), total_record_count=len(case["record_manifest"]))
    return {"eligible": True, "reason": "新原始事件与已有案件精确关系匹配", "case": case,
            "incident": incident, "proof": proof, "new_evidence_ids": added,
            "new_record_keys": proof["new_record_keys"], "source_run_id": source_run_id}


def _delta_specs(case, proof):
    """Every task contains a new event; old-only indicators stay historical."""
    new = set(proof["new_evidence_ids"])
    available = new | set(proof["known_evidence"])
    indicators = [i for i in case["indicators"] if set(i["evidence_ids"]) & new and set(i["evidence_ids"]) <= available]
    records = {e["id"]: e["content"] for e in case["evidence"]}
    result = []
    for role in ROLES:
        allowed = set(case["role_catalog"][role]["evidence_ids"])
        scope = new & allowed
        if not scope:
            continue
        # Windows generic views of Sysmon events duplicate process analysis
        # unless a Windows-role rule actually requires them.
        role_items = [i for i in indicators if i["role"] == role]
        if (role == "correlator" and not role_items or role == "windows" and not role_items
                and all(records[i].get("service") == "sysmon" for i in scope)):
            continue
        scope |= {e for i in role_items for e in i["evidence_ids"]}
        # Explicit question anchors make a raw relation review possible even
        # when a particular relationship has no catalog detection indicator.
        for issue in proof["prior_issues"]:
            if not set(issue["anchor_ids"]) <= allowed:
                continue
            witness = build_relation_witness(case, issue["kind"], issue["anchor_ids"], sorted(new & allowed), sorted(allowed))
            if witness["matches"]:
                scope.update(issue["anchor_ids"])
        result.append({"id": "D%03d" % (len(result)+1), "role": role,
            "goal": "只分析本轮新日志及必要原锚点，核对其对已有案件结论的影响",
            "evidence_ids": sorted(scope), "depends_on": [], "action": "live_evidence_delta",
            "new_evidence_ids": sorted(scope & new), "reused_evidence_ids": sorted(scope-new)})
    return result


def history_projection(proof):
    """Immutable pre-run opinions, distinct from this run's issue outcomes."""
    return {**{key: deepcopy(proof[key]) for key in (
        "source_run_id", "source_run_digest", "source_event_anchor", "source_case_digest",
        "prior_issues", "proof_digest")},
        "prior_issues_digest": digest(proof["prior_issues"])}


class DeltaWindowsRunner(AdaptiveWindowsRunner):
    """No planner call, old worker replay or repeated no-progress recheck."""
    def __init__(self, run_id, request, prepared, settings=None, callback=None, cancel_event=None):
        self._delta = deepcopy(prepared["proof"])
        case = prepared["case"]
        self._delta_tasks = _delta_specs(case, self._delta)
        if not self._delta_tasks:
            raise ValueError("没有能够承接新增日志的授权角色，未调用模型")
        scope = {i for task in self._delta_tasks for i in task["evidence_ids"]}
        new = set(self._delta["new_evidence_ids"])
        # Initial scope is only inherited anchor context actually needed by
        # the new tasks. New IDs are granted in a later explicit event.
        initial = sorted(scope-new)
        if not initial:
            initial = [next(iter(self._delta["old_to_new"].values()))]
        incident = deepcopy(prepared["incident"])
        incident["initial_evidence_ids"] = initial
        super().__init__(run_id, request, case, settings, callback, cancel_event, incident=incident)
        self._investigation.update(schema_version=3, live_delta=deepcopy(self._delta), history_projection_version=1)
        self.r["limitations"].append(self._delta["offline_scope"])
        self.r["limitations"].append("实时增量运行只分析新原始事件及必要锚点；历史意见仅供质疑，旧发现不会复制成新增结果。")

    def _refresh_active(self):
        super()._refresh_active()
        if hasattr(self, "_delta"):
            new = set(self._delta["new_evidence_ids"])
            self._indicators = {k: v for k, v in self._indicators.items() if set(v["evidence_ids"]) & new}
            for scope in self._active_catalog.values():
                scope["indicator_ids"] = [i for i in scope["indicator_ids"] if i in self._indicators]
            self._investigation["coverage"].update(inherited_records=len(self._investigation["initial_evidence_ids"]),
                previously_known_records=len(self._delta["previous_record_keys"]),
                delta_new_records=len(new), avoided_old_analysis_records=len(self._delta["previous_record_keys"]))

    def _investigation_event(self, kind, status, message, detail=None, actor="supervisor", target="critic"):
        projection = deepcopy({k: v for k, v in self._investigation.items() if k != "live_delta"})
        projection["live_delta"] = {k: deepcopy(self._delta[k]) for k in (
            "source_run_id", "source_run_digest", "source_event_anchor", "source_case_digest",
            "new_evidence_ids", "new_analysis_ids", "new_record_keys", "prior_status", "offline_scope")}
        # Unmatched unresolved questions remain visible without reopening or
        # analyzing them again. Their anchors already use this case's IDs;
        # source_evidence_ids still belong to each historical source run.
        projection["live_delta"].update(history_projection(self._delta))
        self.event(actor, target, kind, status, message,
                   {**deepcopy(detail or {}), "investigation": projection})

    def _prepare_input(self):
        WindowsMultiAgentRunner._prepare_input(self)
        self._refresh_active()
        self._investigation_event("investigation_started", "ok", "新日志触发增量案件；仅重用必要锚点，跳过原分析与规划调用", {
            "context": deepcopy(self._case["context"]), "source_run_id": self._delta["source_run_id"],
            "new_evidence_ids": self._delta["new_evidence_ids"]}, actor="intake", target="supervisor")
        self._investigation_event("live_delta_started", "ok", "原运行及原始批次已核验；新建独立封存的增量复核", {
            "source_run_id": self._delta["source_run_id"], "new_analysis_ids": self._delta["new_analysis_ids"],
            "new_evidence_ids": self._delta["new_evidence_ids"]})

    def _review_context(self, candidates, allow_recheck):
        value = super()._review_context(candidates, allow_recheck)
        value["live_delta"] = {"source_run_id": self._delta["source_run_id"],
            "new_evidence_ids": self._delta["new_evidence_ids"],
            "unverified_prior_findings": deepcopy(self._delta["prior_findings"]),
            "instruction": "历史结论不是新证据；只核对本轮日志是否回答原问题或改变关系判断。"}
        return value

    def _execute_multi(self):
        self._prepare_input()
        self._check()
        new = list(self._delta["new_evidence_ids"])
        request = {"id": "ER001", "purpose": "live_delta", "kind": "new_related_events",
            "existing_ids": list(self._views), "evidence_ids": new, "status": "received",
            "source_run_id": self._delta["source_run_id"], "record_ids": [e["content"]["record_id"] for e in self._case["evidence"] if e["id"] in new],
            **request_provenance(self._case, new)}
        self._investigation["evidence_requests"].append(request)
        self._disclosed.update(new)
        self._refresh_active()
        self._investigation_event("evidence_received", "ok", "增量原文已核验并保留原批次、记录及哈希，交给授权 Agent", {"request": request})
        # Reopen both formerly unresolved and answered questions when the new
        # evidence has a direct relation. No new match means no model retry.
        options = list(self._delta["prior_issues"])
        anchors = list(self._investigation["initial_evidence_ids"])
        options.extend({"kind": kind, "anchor_ids": [ident]} for kind in KINDS for ident in anchors)
        seen = set()
        for option in options:
            key = (option["kind"], tuple(option["anchor_ids"]))
            if key in seen or len(self._investigation["issues"]) >= 2:
                continue
            seen.add(key)
            if not set(option["anchor_ids"]) <= set(self._views):
                continue
            witness = build_relation_witness(self._case, option["kind"], option["anchor_ids"], new, list(self._views))
            matches = list(dict.fromkeys(m["evidence_id"] for m in witness["matches"]))
            if not matches:
                continue
            issue = self._open_issue(option["kind"], option["anchor_ids"], "live_arrival", "新日志与原锚点直接匹配，重新独立复核")
            issue.update(status="investigating", evidence_ids=matches)
            if option.get("source_issue_id"):
                issue.update(source_issue_id=option["source_issue_id"], source_review=deepcopy(option["review"]),
                             inherited_from_run_id=self._delta["source_run_id"], source_status=option["status"])
                self._investigation_event("issue_reopened", "info", "保留上一轮意见；新证据触发原问题再次复核", {"issue": issue}, actor="critic")
            self._update_witness(issue)
        for spec in self._delta_tasks:
            task = self._register_task(spec, 0, None)
            for issue in self._investigation["issues"]:
                if set(issue["anchor_ids"] + issue["evidence_ids"]) <= set(task["evidence_ids"]):
                    issue["task_ids"].append(task["id"])
            self._message("supervisor", task["role"] + ":" + task["id"], "evidence_handoff", "交付新日志及必要锚点；不重复运行原任务", task, spec["new_evidence_ids"])
        self.r["collaboration"]["plan"] = {"source": "host_live_delta", "status": "validated",
            "reason": "宿主按新原始事件的授权角色派发增量任务，跳过旧任务及规划模型。", "tasks": deepcopy(self._delta_tasks)}
        self.node("planner", "done")
        self.event("supervisor", "planner", "plan_validated", "ok", "仅分派含新增原文的任务，不重复规划", {
            "source": "host_live_delta", "tasks": deepcopy(self._delta_tasks), "max_parallel": self.max_parallel})
        self._run_tasks(self._delta_tasks)
        self._question_phase = "final"
        self._review(False)
        self._resolve_issues()
        self._investigation["stop_reason"] = "awaiting_new_logs"
        self._investigation_event("live_delta_completed", "ok", "本轮增量已审阅并记录分歧；等待新的相关原文才再次调用模型")
        self._check()
        with self.lock:
            self._finalize_findings()
            for node in self.r["nodes"]:
                if node["status"] != "idle":
                    node["status"] = "done"
            self.node("reporter", "done")
            if self.r["status"] == "running":
                self.r["status"] = "completed"
            self.r["summary"] = "实时新增%d条相关原文，重用%d条必要锚点；跳过%d条旧记录的重复分析与规划调用。%d项任务完成交叉复核，%d个问题获得上下文回答。" % (
                len(new), len(self._investigation["initial_evidence_ids"]), len(self._delta["previous_record_keys"]), len(self._tasks),
                sum(i["status"] == "resolved" for i in self._investigation["issues"]))


def verify_delta(bundle):
    """Own-run consistency; source authenticity stays a referenced boundary."""
    from .windows_investigation_audit import _ids
    investigation, case = bundle["collaboration"]["investigation"], bundle["windows_case"]
    proof = investigation["live_delta"]
    if (proof.get("schema_version") != 1 or proof.get("proof_digest") != digest({k: v for k, v in proof.items() if k != "proof_digest"})
            or not re.fullmatch(r"[a-f0-9]{16}", proof["source_run_id"]) or proof["source_run_id"] == bundle["id"]
            or any(not re.fullmatch(r"[a-f0-9]{64}", proof[k]) for k in ("source_run_digest", "source_event_anchor", "source_case_digest"))
            or proof.get("prior_status") != "unverified_historical_opinions"):
        raise ValueError("增量来源引用、摘要或历史意见边界无效")
    if "history_projection_version" in investigation:
        if investigation["history_projection_version"] != 1:
            raise ValueError("增量历史问题投影版本不支持")
        expected_history = history_projection(proof)
        projections = [e.get("data", {}).get("investigation") for e in bundle["events"]
                       if isinstance(e.get("data", {}).get("investigation"), dict)]
        if not projections:
            raise ValueError("增量运行缺少历史问题登记事件")
        for projected in projections:
            view = projected.get("live_delta", {})
            if (projected.get("history_projection_version") != 1
                    or any(view.get(k) != v for k, v in expected_history.items())):
                raise ValueError("事件中的历史问题、来源锚点或摘要与冻结增量证明不一致")
    pool = {e["id"]: e for e in case["evidence"]}
    keys = {record_key(e): e["id"] for e in pool.values()}
    previous = _ids(proof["previous_record_keys"], "历史记录", keys, minimum=1)
    import hashlib
    manifest = {(r["analysis_id"], r["original_record_id"]): r["sha256"] for r in case["record_manifest"]}
    known = proof["known_evidence"]
    # Old v0.12/v0.13 proofs have no historical subcases. New rolling snapshots
    # may legitimately have selected_records=0 for a previously observed source.
    # Validate its bounded subcase against the retained scan digest before using
    # that source's record manifest as a duplicate witness.
    historical = proof.get("historical_source_cases", [])
    from .windows_case import verify_case, _size
    if not isinstance(historical, list) or len(historical) > 7 or _size(historical) > 2 * 1024 * 1024:
        raise ValueError("历史去重子案例数量或字节预算无效")
    summaries = {r["analysis_id"]: r for r in case["context"]["source_summaries"]}
    needed, seen_sources = {}, set()
    for witness in known.values():
        key = witness["analysis_id"], witness["record_id"]
        if key not in manifest:
            needed.setdefault(key[0], set()).add(key[1])
    for historical_case in historical:
        if historical_case.get("schema_version") != 1 or not verify_case(historical_case)["valid"]:
            raise ValueError("历史去重子案例未通过原文重算校验")
        source = historical_case["source"]
        sid = source["analysis_id"]
        summary = summaries.get(sid)
        if (sid in seen_sources or sid not in proof["previous_source_ids"] or not summary
                or sid not in needed
                or any(source.get(k) != summary.get(k) for k in
                       ("analysis_digest", "input_sha256", "filename", "hayabusa_job_id"))
                or len(historical_case["record_manifest"]) != summary["total_records"]
                or set(historical_case["selection"]["selected_record_ids"]) != needed[sid]):
            raise ValueError("历史去重子案例与保留的原始批次摘要或见证范围不一致")
        seen_sources.add(sid)
        for row in historical_case["record_manifest"]:
            manifest[sid, row["record_id"]] = row["sha256"]
    if seen_sources != set(needed):
        raise ValueError("历史去重见证缺少可复算的原始子案例")
    for ident, witness in known.items():
        row = pool[ident]["content"]
        raw = witness["raw"] if witness["raw"] is not None else row["raw"]
        if (witness["analysis_id"] not in proof["previous_source_ids"]
                or manifest.get((witness["analysis_id"], witness["record_id"])) != witness["sha256"]
                or hashlib.sha256(raw.encode("utf-8")).hexdigest() != witness["sha256"]
                or record_key({"content": {**row, "raw": raw}}) != record_key(pool[ident])):
            raise ValueError("历史原文去重见证与原始批次或规范化事件身份不一致")
    known_keys = {record_key(pool[i]) for i in known}
    expected, seen_new = set(), set()
    for ident, e in pool.items():
        key = record_key(e)
        if key not in known_keys and key not in seen_new:
            expected.add(ident)
            seen_new.add(key)
    added = _ids(proof["new_evidence_ids"], "增量新记录", pool, minimum=1)
    if added != expected or proof["new_record_keys"] != [record_key(e) for e in pool.values() if e["id"] in added]:
        raise ValueError("增量范围混入已知原文或丢失新记录")
    mapping = proof["old_to_new"]
    if (not isinstance(mapping, dict) or not set(mapping.values()) <= set(pool)
            or {record_key(pool[i]) for i in mapping.values()} != previous):
        raise ValueError("旧编号与原文身份映射不完整")
    initial = _ids(investigation["initial_evidence_ids"], "重用锚点", pool, minimum=1)
    if initial & added or not initial <= set(known):
        raise ValueError("增量初始范围不是已存在的原文锚点")
    requests = investigation["evidence_requests"]
    stopped = bundle["status"] in ("cancelled", "failed")
    if not requests and stopped:
        return
    if len(requests) != 1:
        raise ValueError("增量授权回执数量无效")
    request = requests[0]
    if (request.get("purpose") != "live_delta" or set(request["existing_ids"]) != initial
            or request["evidence_ids"] != proof["new_evidence_ids"] or request["status"] != "received"
            or request.get("source_run_id") != proof["source_run_id"]
            or any(request.get(k) != v for k, v in request_provenance(case, request["evidence_ids"]).items())):
        raise ValueError("增量回执与实际新原文及来源不一致")
    active = initial | added
    expected_specs = {t["id"]: t for t in _delta_specs(case, proof)}
    tasks = {t["id"]: t for t in bundle["collaboration"]["tasks"]}
    if not stopped and set(tasks) != set(expected_specs):
        raise ValueError("增量角色任务与可复算分派不一致")
    for ident, task in tasks.items():
        if ident not in expected_specs or any(task.get(k) != v for k, v in expected_specs[ident].items()):
            raise ValueError("增量任务扩权或重复旧记录分析")
        if not set(task["evidence_ids"]) <= active or not set(task["new_evidence_ids"]) & added:
            raise ValueError("增量任务必须包含本轮新证据")
    for issue in investigation["issues"]:
        _ids(issue["anchor_ids"], "增量问题锚点", initial, minimum=1, maximum=6)
        _ids(issue["evidence_ids"], "增量问题证据", added, minimum=1)
        witness = build_relation_witness(case, issue["kind"], issue["anchor_ids"], issue["evidence_ids"], list(active))
        if issue["relationship_witness"] != witness or not witness["matches"]:
            raise ValueError("增量问题缺少可复算的直接关系")
        allowed = {t["id"] for t in tasks.values() if set(issue["anchor_ids"]+issue["evidence_ids"]) <= set(t["evidence_ids"])}
        if set(issue["task_ids"]) != allowed:
            raise ValueError("增量问题分析任务绑定不一致")
        if issue["status"] == "resolved":
            review = issue["review"]
            citations = _ids(review["evidence_ids"], "增量复核引用", issue["evidence_ids"], minimum=1)
            if (review["status"] != "addressed" or not allowed or any(tasks[t]["status"] != "completed" for t in allowed)
                    or not citations & {m["evidence_id"] for m in witness["matches"]}
                    or bundle["mode"] == "api" and review["source"] != "model"):
                raise ValueError("增量问题解决缺少实际分析、直接见证或本轮模型复核")
            if bundle["mode"] == "api" and not any(
                    all(h.get(k) == review.get(k) for k in ("source", "status", "reason", "evidence_ids"))
                    for h in issue["review_history"]):
                raise ValueError("增量问题没有本轮模型复核意见历史")
        for review in issue["review_history"]:
            seq = review["event_seq"]
            if type(seq) is not int or not 1 <= seq <= len(bundle["events"]):
                raise ValueError("增量复核意见没有真实事件")
            event = bundle["events"][seq-1]
            saved = event.get("data", {}).get("issue", {})
            if (event["kind"] not in ("issue_reviewed", "issue_resolved", "issue_unresolved")
                    or saved.get("id") != issue["id"] or review not in saved.get("review_history", [])):
                raise ValueError("增量复核意见与事件中的实际回答不一致")
        if issue.get("source_issue_id"):
            prior = next((q for q in proof["prior_issues"] if q["source_issue_id"] == issue["source_issue_id"]
                          and q["kind"] == issue["kind"] and q["anchor_ids"] == issue["anchor_ids"]), None)
            if (not prior or issue["kind"] != prior["kind"] or issue["anchor_ids"] != prior["anchor_ids"]
                    or issue["source_review"] != prior["review"] or issue["source_status"] != prior["status"]):
                raise ValueError("增量复核改写了引用的原问题与历史意见")
    coverage = investigation["coverage"]
    from .windows_context_flow import context_counts
    active_count = sum(set(i["evidence_ids"]) <= active for i in case["indicators"])
    counts = {"pool_records": len(pool), "initial_records": len(initial), "disclosed_records": len(active),
        "new_records": len(added), "withheld_records": len(pool)-len(active), "inherited_records": len(initial),
        "total_source_records": len(case["record_manifest"]), "pool_indicators": len(case["indicators"]),
        "disclosed_indicators": active_count, "withheld_indicators": len(case["indicators"])-active_count,
        "previously_known_records": len(previous), "delta_new_records": len(added), "avoided_old_analysis_records": len(previous),
        **context_counts(case, active)}
    if (any(coverage.get(k) != v for k, v in counts.items()) or set(coverage["disclosed_evidence_ids"]) != active
            or investigation["context"] != context_summary(case)):
        raise ValueError("增量新增、重用或来源覆盖计数不一致")
    indicators = {i["id"]: i for i in case["indicators"]}
    if any(not set(f["evidence_ids"]) <= active or not set(indicators[f["indicator_id"]]["evidence_ids"]) & added for f in bundle["findings"]):
        raise ValueError("历史发现被复制为本轮新增结果")
    if any(e["kind"] == "model_call" and e["actor"] == "planner" for e in bundle["events"]):
        raise ValueError("增量运行不应重复调用初始规划模型")
