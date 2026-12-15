"""Recompute adaptive evidence grants when verifying an exported run.

This is an internal consistency check against the saved case, not a source
authenticity or external timestamp guarantee.
"""


def _verify_v1(bundle):
    investigation = bundle.get("collaboration", {}).get("investigation")
    if investigation is None:
        return []
    errors = []
    try:
        from .windows_incidents import select_related
        case = bundle["windows_case"]
        if (not isinstance(investigation, dict) or type(investigation.get("schema_version")) is not int
                or investigation["schema_version"] != 1):
            raise ValueError("问题驱动调查结构无效")
        pool = {e["id"] for e in case["evidence"]}
        initial = investigation["initial_evidence_ids"]
        if (not isinstance(initial, list) or not initial or any(not isinstance(i, str) for i in initial)
                or len(set(initial)) != len(initial) or not set(initial) <= pool):
            raise ValueError("初始证据不在封存案件池内")
        issues = investigation["issues"]
        if not isinstance(issues, list) or len(issues) > 2:
            raise ValueError("问题数量超过宿主上限")
        issue_map = {issue["id"]: issue for issue in issues}
        if len(issue_map) != len(issues):
            raise ValueError("问题标识重复")
        tasks = {t["id"]: t for t in bundle["collaboration"]["tasks"]}
        disclosed, grants, authorized_tasks = set(initial), {}, {}
        requests = investigation["evidence_requests"]
        if not isinstance(requests, list) or len(requests) > 2:
            raise ValueError("补证请求超出上限")
        for request in requests:
            issue = issue_map[request["issue_id"]]
            if request["issue_id"] in grants:
                raise ValueError("同一问题补证重复")
            if (request["kind"] != issue["kind"] or request["anchor_ids"] != issue["anchor_ids"]
                    or set(request["existing_ids"]) != disclosed):
                raise ValueError("补证请求不对应当时已披露范围或原问题")
            if request["status"] == "requested" and bundle["status"] in ("cancelled", "failed"):
                continue
            result = select_related(case, {"kind": request["kind"], "anchor_ids": request["anchor_ids"],
                                         "existing_ids": request["existing_ids"], "limit": 12})
            expected = {"found": "received", "not_found": "unavailable", "denied": "denied"}[result["status"]]
            if (request["status"] != expected or any(request.get(k) != result[k]
                    for k in ("evidence_ids", "record_ids", "relation", "omitted_count"))):
                raise ValueError("补证结果不能从案件原文关系重新计算")
            added = set(result["evidence_ids"])
            grants[issue["id"]] = added
            disclosed |= added
            if set(issue["evidence_ids"]) != added:
                raise ValueError("问题证据与真实补证回执不一致")
            covered = set()
            for task_id in issue["task_ids"]:
                task = tasks[task_id]
                scope = set(issue["anchor_ids"]) | added
                if (task_id in authorized_tasks or task.get("issue_id") != issue["id"]
                        or task.get("round") != request["round"] or request["round"] not in (1, 2)
                        or not set(task["evidence_ids"]) <= scope):
                    raise ValueError("补证任务超出当时已授权范围")
                authorized_tasks[task_id] = scope
                covered.update(task["evidence_ids"])
            if added and not added <= covered and issue["status"] == "resolved":
                raise ValueError("已解决问题仍有未经任务分析的新证据")
        for task in tasks.values():
            if task.get("issue_id"):
                if (task["issue_id"] not in issue_map or task["id"] not in authorized_tasks
                        or task.get("round") not in (1, 2)):
                    raise ValueError("补证任务没有对应已登记问题和授权回执")
                allowed = authorized_tasks[task["id"]]
            else:
                if task.get("round") != 0:
                    raise ValueError("后续任务缺少补证问题标识")
                allowed = set(initial)
            role_scope = set(case["role_catalog"][task["role"]]["evidence_ids"])
            if not set(task["evidence_ids"]) <= allowed & role_scope:
                raise ValueError("任务引用了尚未授权的池内证据")
        for issue in issues:
            if not set(issue["anchor_ids"]) <= set(initial):
                raise ValueError("问题锚点不是初始已披露证据")
            if issue["status"] == "resolved":
                review = issue["review"]
                ids = set(review["evidence_ids"])
                if (not ids or not ids <= grants.get(issue["id"], set()) or review["status"] != "addressed"
                        or not issue["task_ids"] or any(tasks[t]["status"] != "completed" for t in issue["task_ids"])
                        or bundle["mode"] == "api" and review["source"] != "model"):
                    raise ValueError("问题解决缺少新增关系证据、已完成任务或有效复核")
        coverage = investigation["coverage"]
        expected_counts = {"pool_records": len(pool), "initial_records": len(initial),
                           "disclosed_records": len(disclosed), "new_records": len(disclosed-set(initial)),
                           "withheld_records": len(pool-disclosed), "total_source_records": len(case["record_manifest"])}
        active_indicators = sum(set(i["evidence_ids"]) <= disclosed for i in case["indicators"])
        expected_counts.update(pool_indicators=len(case["indicators"]), disclosed_indicators=active_indicators,
                               withheld_indicators=len(case["indicators"])-active_indicators)
        if any(coverage.get(k) != v for k, v in expected_counts.items()) or set(coverage["disclosed_evidence_ids"]) != disclosed:
            raise ValueError("初始、补证、未披露和全批覆盖计数不一致")
        if any(not set(f["evidence_ids"]) <= disclosed for f in bundle["findings"]):
            raise ValueError("最终结果混入未披露的补证池证据")
    except (ValueError, KeyError, TypeError, AttributeError, IndexError) as exc:
        errors.append("补证调查：" + str(exc)[:180])
    return errors


def _ids(value, label, known=None, minimum=0, maximum=80):
    if (not isinstance(value, list) or not minimum <= len(value) <= maximum
            or any(not isinstance(i, str) for i in value) or len(value) != len(set(value))
            or known is not None and not set(value) <= set(known)):
        raise ValueError(label + "标识范围或数量无效")
    return set(value)


def _continuation(investigation, case):
    """Inherited authority requires a sealed source proof, never bare claims."""
    from .security import canonical, digest, verify_bundle
    continuation = investigation.get("continuation")
    if continuation is None:
        return {}
    source = continuation["source_bundle"]
    if len(canonical(source)) > 1536 * 1024:
        raise ValueError("续查来源审计包超出大小限制")
    cursor, depth = source, 1
    while True:
        previous = cursor.get("collaboration", {}).get("investigation", {}).get("continuation")
        if previous is None:
            break
        depth += 1
        if depth > 2:
            raise ValueError("续查来源嵌套超过两层")
        cursor = previous["source_bundle"]
    if (source.get("status") not in ("completed", "degraded", "cancelled", "failed")
            or not verify_bundle(source)["valid"] or source.get("windows_case") != case
            or continuation.get("source_run_id") != source["id"]
            or continuation.get("source_run_digest") != digest(source)
            or continuation.get("source_case_digest") != digest(case)
            or continuation.get("source_event_anchor") != source["events"][-1]["hash"]):
        raise ValueError("续查来源、封存摘要或案件绑定不一致")
    prior = source["collaboration"]["investigation"]
    unresolved = {i["id"]: i for i in prior["issues"] if i["status"] == "unresolved"}
    chosen = continuation.get("issues")
    if (not isinstance(chosen, list) or not 1 <= len(chosen) <= 2
            or len({i["id"] for i in chosen}) != len(chosen)
            or any(unresolved.get(i["id"]) != i for i in chosen)
            or continuation.get("disclosed_evidence_ids") != prior["coverage"]["disclosed_evidence_ids"]
            or set(investigation["initial_evidence_ids"]) != set(continuation["disclosed_evidence_ids"])):
        raise ValueError("继承问题或已披露范围不等于源运行的实际状态")
    return {i["id"]: i for i in chosen}


def _verify_v2(bundle, staged=False):
    from .security import digest
    from .windows_incidents import select_related, build_relation_witness
    investigation, case = bundle["collaboration"]["investigation"], bundle["windows_case"]
    pool = {e["id"] for e in case["evidence"]}
    initial = _ids(investigation["initial_evidence_ids"], "初始证据", pool, minimum=1)
    batches, stage_rows, available_by_stage = [], [], []
    if staged:
        from .windows_context_flow import validate_arrival_batches
        batches = validate_arrival_batches(case, investigation["arrival_batches"], initial)
        if investigation.get("continuation") is not None:
            raise ValueError("分批调查不能混入继承运行授权")
        available = set()
        for batch in batches:
            available.update(batch["evidence_ids"])
            available_by_stage.append(set(available))
        stage_rows = investigation["batch_stages"]
        if (not isinstance(stage_rows, list) or not 1 <= len(stage_rows) <= len(batches)
                or investigation["active_stage"] != len(stage_rows)-1):
            raise ValueError("批次到达记录或当前阶段不一致")
        arrivals = [e for e in bundle["events"] if e.get("kind") == "evidence_batch_arrived"]
        if len(arrivals) != len(stage_rows):
            raise ValueError("批次缺少实际到达事件")
        for index, row in enumerate(stage_rows):
            expected = {"stage_index": index, "stage_id": batches[index]["id"],
                        "batch_id": batches[index]["id"],
                        "available_evidence_ids": sorted(available_by_stage[index]),
                        "arrived_evidence_ids": batches[index]["evidence_ids"]}
            if any(row.get(k) != v or arrivals[index]["data"].get(k) != v for k, v in expected.items()):
                raise ValueError("批次提前到达、重复或与冻结原文范围不一致")
            _ids(row["disclosed_before"], "批次开始前披露范围", available_by_stage[max(0, index-1)], minimum=1)
            if index and arrivals[index]["seq"] <= arrivals[index-1]["seq"]:
                raise ValueError("批次到达顺序无效")
    inherited = _continuation(investigation, case)
    issues = investigation["issues"]
    if not isinstance(issues, list) or len(issues) > 2:
        raise ValueError("问题数量超过宿主上限")
    issue_map = {i["id"]: i for i in issues}
    if len(issue_map) != len(issues) or not set(inherited) <= set(issue_map):
        raise ValueError("问题标识重复或丢失继承问题")
    task_rows = bundle["collaboration"]["tasks"]
    tasks = {t["id"]: t for t in task_rows}
    if len(tasks) != len(task_rows):
        raise ValueError("任务标识重复")
    grants, grant_order, authorized, inherited_history = {}, {}, {}, {}
    for ident, issue in issue_map.items():
        _ids(issue["anchor_ids"], "原问题锚点", initial, minimum=1, maximum=6)
        old = inherited.get(ident)
        if old:
            if (issue["kind"] != old["kind"] or issue["anchor_ids"] != old["anchor_ids"]
                    or issue.get("source_review") != old["review"]
                    or issue.get("source_task_ids") != old["task_ids"]
                    or issue.get("inherited_from_run_id") != investigation["continuation"]["source_run_id"]):
                raise ValueError("继承问题的原始关系、复核或任务来源已被改写")
            grants[ident] = _ids(old["evidence_ids"], "继承问题证据", initial)
            grant_order[ident] = list(old["evidence_ids"])
            inherited_history[ident] = old.get("review_history", [])
        else:
            grants[ident], grant_order[ident], inherited_history[ident] = set(), [], []
    rounds = investigation.get("followup_rounds", [])
    if not isinstance(rounds, list) or len(rounds) > 2:
        raise ValueError("自动续查超过两轮")
    followups = {}
    for cycle, row in enumerate(rounds, 1):
        if (type(row.get("round")) is not int or row["round"] != cycle or row.get("cycle") != cycle
                or row.get("action") != "relationship_recheck" or len(row["issue_ids"]) != 1
                or row["issue_ids"][0] not in issue_map or row["request_id"] in followups):
            raise ValueError("续查轮次、问题或请求绑定无效")
        followups[row["request_id"]] = row
    requests = investigation["evidence_requests"]
    if not isinstance(requests, list) or len(requests) > (2*len(batches)+2 if staged else 4):
        raise ValueError("补证与续查请求总量超过上限")
    seen_requests, initial_issues, visited_followups = set(), set(), set()
    disclosed = set(initial)
    request_stage = 0
    stage_disclosures = {}
    stopped = bundle["status"] in ("cancelled", "failed")

    def register_tasks(ident, task_ids, scope, task_round, cycle=None, reused=None, added=None):
        _ids(task_ids, "问题任务", tasks)
        for tid in task_ids:
            task = tasks[tid]
            if (tid in authorized or task.get("issue_id") != ident or type(task.get("round")) is not int or task["round"] != task_round
                    or not set(task["evidence_ids"]) <= scope):
                raise ValueError("续查任务超出当轮实际授权范围")
            if cycle is not None:
                if (type(task.get("followup_round")) is not int or task["followup_round"] != cycle or task.get("action") != "relationship_recheck"
                        or _ids(task.get("new_evidence_ids"), "任务新增证据", scope) != set(task["evidence_ids"]) & added
                        or _ids(task.get("reused_evidence_ids"), "任务重用证据", scope) != set(task["evidence_ids"]) & reused):
                    raise ValueError("续查任务混淆新增与重用证据")
            authorized[tid] = scope

    for request in requests:
        rid, ident = request["id"], request["issue_id"]
        issue = issue_map[ident]
        if rid in seen_requests or _ids(request["existing_ids"], "当轮已披露证据", pool) != disclosed:
            raise ValueError("补证请求重复或不是当时实际已披露范围")
        seen_requests.add(rid)
        available_ids = None
        if staged:
            index = request["stage_index"]
            if type(index) is not int or not request_stage <= index < len(stage_rows):
                raise ValueError("请求的批次倒退或尚未到达")
            request_stage = index
            available_ids = available_by_stage[index]
            if (request.get("stage_id") != batches[index]["id"] or request.get("batch_id") != batches[index]["id"]
                    or request.get("available_evidence_ids") != sorted(available_ids)
                    or not disclosed <= available_ids):
                raise ValueError("请求跨越当时实际可用批次范围")
            requested_events = [e for e in bundle["events"] if e.get("kind") == "evidence_requested"
                                and e.get("data", {}).get("request", {}).get("id") == rid]
            if (len(requested_events) != 1 or requested_events[0]["seq"] <= arrivals[index]["seq"]
                    or index+1 < len(arrivals) and requested_events[0]["seq"] >= arrivals[index+1]["seq"]
                    or any(requested_events[0]["data"]["request"].get(k) != request.get(k)
                           for k in ("stage_index", "stage_id", "batch_id", "available_evidence_ids", "existing_ids"))):
                raise ValueError("查询没有在对应批次到达后实际发起")
            stage_disclosures[index] = set(disclosed)
        purpose = request.get("purpose")
        original_anchors = set(issue["anchor_ids"])
        before_scope = original_anchors | grants[ident]
        if purpose == "initial" or staged and purpose == "batch_arrival":
            initial_key = (request_stage, ident) if staged else ident
            expected_rounds = (1+10*request_stage, 2+10*request_stage) if staged else (1, 2)
            if (ident in inherited or initial_key in initial_issues or request.get("cycle") != 0
                    or type(request.get("round")) is not int or request["round"] not in expected_rounds
                    or request["kind"] != issue["kind"] or request["anchor_ids"] != issue["anchor_ids"]):
                raise ValueError("初始补证请求不对应原问题")
            if staged and purpose != ("initial" if request_stage == 0 else "batch_arrival"):
                raise ValueError("新批次查询没有标明批次更新目的")
            initial_issues.add(initial_key)
            row = None
        elif purpose == "followup_context":
            row = followups[rid]
            cycle = row["cycle"]
            if (row["issue_ids"] != [ident] or request.get("cycle") != cycle or request.get("round") != cycle
                    or request.get("question_kind") != issue["kind"]
                    or row["query"] != {"kind": request["kind"], "anchor_ids": request["anchor_ids"]}
                    or cycle != len(visited_followups)+1):
                raise ValueError("续查查询没有对应原问题和执行轮次")
            prior_witness = build_relation_witness(case, issue["kind"], issue["anchor_ids"], grant_order[ident], list(disclosed))
            if (not prior_witness["matches"] or row["witness_before_digest"] != digest(prior_witness)
                    or _ids(row["reused_evidence_ids"], "重用证据", disclosed) != before_scope):
                raise ValueError("续查缺少可复算的先前关系见证或合法重用范围")
            if issue["kind"] == "parent_process":
                parents = {m["evidence_id"] for m in prior_witness["matches"]}
                if request["kind"] != "process_activity" or not _ids(request["anchor_ids"], "父进程续查锚点", parents, minimum=1, maximum=6):
                    raise ValueError("父进程续查必须由已经匹配的实际父进程锚定")
            elif request["kind"] != issue["kind"] or request["anchor_ids"] != issue["anchor_ids"]:
                raise ValueError("续查不能改写原问题关系或任意扩展锚点")
            visited_followups.add(rid)
            if staged and row.get("batch_stage") != request_stage:
                raise ValueError("续查轮次与到达批次不一致")
        else:
            raise ValueError("补证请求缺少明确的初查或续查目的")
        if request["status"] == "requested" and stopped:
            if request["evidence_ids"] or row is not None and (row["new_evidence_ids"] or row["task_ids"]):
                raise ValueError("未完成查询不能宣称收到新证据或发起任务")
            continue
        result = select_related(case, {"kind": request["kind"], "anchor_ids": request["anchor_ids"],
                                     "existing_ids": request["existing_ids"], "limit": 12}, available_ids=available_ids)
        expected = {"found": "received", "not_found": "unavailable", "denied": "denied"}[result["status"]]
        reused = []
        if row is None and "reused_evidence_ids" in request:
            # New receipts may reuse an already disclosed exact relation.
            # Older sealed receipts retain their original new-record policy.
            if result["status"] != "denied":
                witness = build_relation_witness(case, issue["kind"], issue["anchor_ids"],
                    sorted(disclosed - original_anchors), list(disclosed))
                reused = list(dict.fromkeys(m["evidence_id"] for m in witness["matches"]))[:12]
            if request["reused_evidence_ids"] != reused:
                raise ValueError("初始补证重用记录不能由当时已披露的精确字段关系复算")
            from .windows_context_flow import request_provenance
            if request.get("reused_provenance") != request_provenance(case, reused):
                raise ValueError("重用关系证据的来源或原始批次不一致")
            if reused:
                expected = "received"
        if request["status"] != expected or any(request.get(k) != result[k] for k in ("evidence_ids", "record_ids", "relation", "omitted_count")):
            raise ValueError("续查结果不能从当前案件原文关系重新计算")
        if case.get("context"):
            from .windows_context_flow import request_provenance
            if any(request.get(k) != v for k, v in request_provenance(case, result["evidence_ids"]).items()):
                raise ValueError("跨来源补证回执的原批次、记录或来源计数不一致")
        added = set(result["evidence_ids"])
        disclosed |= added
        if staged:
            stage_disclosures[request_stage] = set(disclosed)
        grants[ident] |= added | set(reused)
        grant_order[ident].extend(i for i in result["evidence_ids"] + reused if i not in grant_order[ident])
        if row is None:
            tids = [tid for tid in issue["task_ids"] if not tasks[tid].get("followup_round")
                    and (not staged or tasks[tid].get("batch_stage") == request_stage)]
            register_tasks(ident, tids, original_anchors | grants[ident], request["round"])
            if "reused_evidence_ids" in request:
                for tid in tids:
                    scope = set(tasks[tid]["evidence_ids"])
                    if (_ids(tasks[tid].get("new_evidence_ids"), "初查任务新增证据", scope) != scope & added
                            or _ids(tasks[tid].get("reused_evidence_ids"), "初查任务重用证据", scope) != scope & (original_anchors | set(reused))):
                        raise ValueError("初查任务混淆新增与重用关系证据")
        else:
            if _ids(row["new_evidence_ids"], "本轮新增证据", disclosed) != added:
                raise ValueError("续查把已有证据虚报为新增")
            register_tasks(ident, row["task_ids"], before_scope | added, 2+row["cycle"], row["cycle"], before_scope, added)
        if staged:
            for tid, scope in authorized.items():
                task = tasks[tid]
                stage = task.get("batch_stage")
                if (type(stage) is not int or not 0 <= stage <= request_stage
                        or task.get("batch_id") != batches[stage]["id"]
                        or not scope <= available_by_stage[stage]):
                    raise ValueError("任务读取了尚未到达批次或伪造批次来源")
    if visited_followups != set(followups):
        raise ValueError("续查轮次缺少对应真实检索请求")
    for task in tasks.values():
        if task.get("issue_id"):
            if task["id"] not in authorized or task["issue_id"] not in issue_map:
                raise ValueError("任务伪造了续查问题或缺少实际授权回执")
            allowed = authorized[task["id"]]
        else:
            if task.get("round") != 0:
                raise ValueError("后续任务缺少问题与轮次绑定")
            allowed = initial
            if staged and (task.get("batch_stage") != 0 or task.get("batch_id") != batches[0]["id"]):
                raise ValueError("初始任务没有绑定首批")
        role_ids = set(case["role_catalog"][task["role"]]["evidence_ids"])
        _ids(task["evidence_ids"], "任务证据", allowed & role_ids, minimum=1)
    events = bundle["events"]
    for ident, issue in issue_map.items():
        if issue["status"] not in ("resolved", "unresolved"):
            raise ValueError("终态调查仍含未结束或未知的问题状态")
        if _ids(issue["evidence_ids"], "累计问题证据", disclosed) != grants[ident]:
            raise ValueError("问题累计证据不等于继承记录与实际新增记录的去重并集")
        tids = _ids(issue["task_ids"], "问题全部任务", tasks)
        if tids != {tid for tid in authorized if tasks[tid]["issue_id"] == ident}:
            raise ValueError("问题任务清单不等于实际授权任务")
        expected_witness = build_relation_witness(case, issue["kind"], issue["anchor_ids"], issue["evidence_ids"], list(disclosed))
        if issue.get("relationship_witness") != expected_witness and not (not grants[ident] and issue.get("relationship_witness") is None):
            raise ValueError("问题关系见证不能从已披露原始字段复算")
        count = sum(ident in r["issue_ids"] for r in rounds)
        if issue.get("followup_count") != count:
            raise ValueError("问题续查次数不等于实际轮次")
        history, prefix = issue.get("review_history"), inherited_history[ident]
        if not isinstance(history, list) or len(history) > 128 or history[:len(prefix)] != prefix:
            raise ValueError("问题复核历史被丢弃或改写")
        seen_sequences = set()
        for review in history[len(prefix):]:
            seq = review["event_seq"]
            if (type(seq) is not int or not 1 <= seq <= len(events) or seq in seen_sequences
                    or type(review["cycle"]) is not int or not 0 <= review["cycle"] <= 2
                    or type(review["batch"]) is not int or not 0 <= review["batch"] <= 128
                    or review["status"] not in ("addressed", "unresolved")
                    or not set(review["evidence_ids"]) <= grants[ident]):
                raise ValueError("复核历史的轮次、事件或引用范围无效")
            event = events[seq-1]
            if staged:
                stage = review.get("batch_stage")
                if (type(stage) is not int or not 0 <= stage < len(stage_rows)
                        or not set(review["evidence_ids"]) <= available_by_stage[stage]
                        or seq <= arrivals[stage]["seq"]
                        or stage+1 < len(arrivals) and seq >= arrivals[stage+1]["seq"]):
                    raise ValueError("模型复核历史引用了未来批次或错误阶段")
            snap = event.get("data", {}).get("issue", {})
            expected_kinds = ("issue_resolved", "issue_unresolved") if review["batch"] == 0 else ("issue_reviewed",)
            if (event.get("kind") not in expected_kinds or snap.get("id") != ident
                    or review not in snap.get("review_history", [])
                    or review["batch"] == 0 and any(snap.get("review", {}).get(k) != review.get(k)
                        for k in ("source", "status", "reason", "evidence_ids"))):
                raise ValueError("复核历史不能对应真实复核事件")
            seen_sequences.add(seq)
        if issue["status"] == "resolved":
            review = issue["review"]
            cited = _ids(review["evidence_ids"], "问题解决引用", grants[ident], minimum=1)
            current_tasks = [tasks[tid] for tid in tids]
            if staged:
                matching_reviews = [h for h in history if all(h.get(k) == review.get(k)
                                    for k in ("source", "status", "reason", "evidence_ids"))]
                reviewed_stage = matching_reviews[-1]["batch_stage"] if matching_reviews else investigation["active_stage"]
                current_tasks = [t for t in current_tasks if t.get("batch_stage") == reviewed_stage]
            covered = set().union(*(set(t["evidence_ids"]) for t in current_tasks)) if current_tasks else set()
            if (review["status"] != "addressed" or not expected_witness["matches"] or not cited <= covered
                    or not cited & {m["evidence_id"] for m in expected_witness["matches"]}
                    or not current_tasks or any(t["status"] != "completed" for t in current_tasks)
                    or bundle["mode"] == "api" and (review["source"] != "model" or not any(
                        all(h.get(k) == review.get(k) for k in ("source", "status", "reason", "evidence_ids")) for h in history[len(prefix):]))):
                raise ValueError("问题解决缺少关系见证、已完成任务或本轮有效模型复核")
    coverage = investigation["coverage"]
    active = sum(set(i["evidence_ids"]) <= disclosed for i in case["indicators"])
    counts = {"pool_records": len(pool), "initial_records": len(initial), "disclosed_records": len(disclosed),
              "new_records": len(disclosed-initial), "withheld_records": len(pool-disclosed),
              "total_source_records": len(case["record_manifest"]), "pool_indicators": len(case["indicators"]),
              "disclosed_indicators": active, "withheld_indicators": len(case["indicators"])-active}
    if any(type(coverage.get(k)) is not int or coverage[k] != v for k, v in counts.items()) or _ids(coverage["disclosed_evidence_ids"], "已披露清单", pool) != disclosed:
        raise ValueError("续查去重覆盖计数与实际授权不一致")
    if staged:
        active = len(stage_rows)-1
        if (coverage.get("active_stage") != active
                or coverage.get("available_records") != len(available_by_stage[active])
                or coverage.get("future_records") != len(pool-available_by_stage[active])):
            raise ValueError("可用批次与未来批次计数不一致")
        for index, row in enumerate(stage_rows):
            expected_requests = [r["id"] for r in requests if r.get("stage_index") == index]
            expected_tasks = [t["id"] for t in task_rows if t.get("batch_stage") == index]
            if row["status"] == "reviewed":
                if row["request_ids"] != expected_requests or row["task_ids"] != expected_tasks:
                    raise ValueError("批次结算任务或请求清单不等于实际执行")
                _ids(row["disclosed_evidence_ids"], "本批结算披露范围", available_by_stage[index], minimum=1)
                if set(row["disclosed_evidence_ids"]) != stage_disclosures.get(index, set(initial)):
                    raise ValueError("批次结算披露范围不等于本批真实授权记录")
                matches = [e for e in events if e.get("kind") == "evidence_batch_reviewed"
                           and e.get("data", {}).get("stage_index") == index]
                if len(matches) != 1 or any(matches[0]["data"].get(k) != v for k, v in row.items()):
                    raise ValueError("批次结果缺少真实结算事件或内容被替换")
        for event in events:
            if event.get("kind") not in ("model_call", "comparison_raw_response", "comparison_raw_failure"):
                continue
            before = [i for i, arrival in enumerate(arrivals) if arrival["seq"] < event["seq"]]
            if not before:
                raise ValueError("首批到达之前已调用模型")
            index, data = before[-1], event["data"]
            ids = data.get("evidence_ids", []) if event["kind"] == "model_call" else data.get("request_evidence_ids", [])
            _ids(ids, "实际模型请求证据", available_by_stage[index])
            if event["kind"] != "model_call" and data.get("stage_index") != index:
                raise ValueError("原始模型回答阶段与实际到达顺序不一致")
    if case.get("context"):
        from .windows_context_flow import context_counts, context_summary
        if investigation.get("context") != context_summary(case) or any(
                coverage.get(k) != v for k, v in context_counts(case, disclosed).items()):
            raise ValueError("同主机跨来源实际授权覆盖与原始证据来源不一致")
    if any(not set(f["evidence_ids"]) <= disclosed for f in bundle["findings"]):
        raise ValueError("最终结果包含尚未披露的证据")


def verify_investigation(bundle):
    try:
        investigation = bundle.get("collaboration", {}).get("investigation")
        if investigation is None:
            return []
        if not isinstance(investigation, dict) or type(investigation.get("schema_version")) is not int:
            raise ValueError("问题驱动调查结构无效")
        if investigation["schema_version"] == 1:
            return _verify_v1(bundle)
        if investigation["schema_version"] == 3:
            from .windows_delta import verify_delta
            verify_delta(bundle)
            return []
        if investigation["schema_version"] == 4:
            _verify_v2(bundle, staged=True)
            return []
        if investigation["schema_version"] != 2:
            raise ValueError("问题驱动调查版本不受支持")
        _verify_v2(bundle)
        return []
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError) as exc:
        return ["补证调查：" + str(exc)[:180]]
