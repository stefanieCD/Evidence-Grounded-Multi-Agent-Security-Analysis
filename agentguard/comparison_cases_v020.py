"""Preregistered staged disclosure of unchanged public Windows records.

Ground truth is recomputed from raw fields without calling the production query,
rule engine or a model. The batch ordering is an experimental intervention, not
an assertion about the capture's original arrival order. Gold is scoring-only.
"""
from copy import deepcopy
import hashlib
from importlib import resources
import json

from . import batch, public_data
from .windows_case import build_case, CURRENT_PROJECTION_VERSION
from .windows_events import normalize
from .security import verify_bundle, digest
from .comparison_cases import (_canonical, _digest, _raw_relation,
                               score_answers as _score_answers,
                               score_run as _score_run)

PROTOCOL = "windows-ablation-v2"
FIXTURE_RESOURCE = "comparison_fixture_v020.json"
FIXTURE_SHA256 = "ca8244fa4d2352f821952bbf00833b742d60b531280493cf8c6d04bd986c8da7"
HISTORY_RESOURCE = "comparison_history_v020.json"
HISTORY_SHA256 = "8879c2da8ac13ee31430a4387dd2d01ca8e8fab2566a72b716591e0c299eb016"
HISTORY_RUN_DIGEST = "ef398a6d4428f532210d432ea432a832dfb54b538e02aa8e65ba341a64b81776"
DEFAULT_CASE_IDS = ("splunk-delayed-parent-network", "splunk-sameimage-negative",
                    "bits-temporal-context", "splunk-historical-parent-dispute")
SCOPE = ("相同原始日志的三批受控披露：检验迟到上下文、同名不同GUID和原始时间矛盾；"
         "批次顺序为预注册实验条件，不是原捕获到达时间。只评分字段关系与引用，"
         "不评分恶意识别，不预设或伪造模型分歧，也不视为独立盲测。")
QUESTIONS = {
    "parent_process": "截至本批已到达的固定证据池中，是否有同主机、300秒内、在锚点之前创建且ProcessGuid等于锚点ParentProcessGuid的实际父进程创建记录？只引用实际匹配记录；同名进程、祖父进程和父进程名称均不能代替。缺证请保留未知。",
    "network_context": "截至本批已到达的固定证据池中，是否有同主机、前后300秒内、明确引用锚点ProcessGuid的Sysmon网络连接或DNS记录？只引用实际匹配记录；同名但不同GUID进程不算匹配。字段关联不等于时间顺序或因果已获证明。缺证请保留未知。",
}
# Explicit record IDs and batch assignment are frozen before any paid calls.
# The two Splunk excerpts were not included in the earlier 80-record excerpt.
_SELECTIONS = (
    {"id": DEFAULT_CASE_IDS[0], "title": "Splunk · 延迟父进程与分批网络上下文",
     "dataset_id": "splunk-sysmon-account", "anchor": 3533,
     "batches": [[3533, 3301], [3474, 3401, 3574], [3453, 3618, 3651]],
     "questions": [("parent_process", [3453]), ("network_context", [3574, 3618, 3651])],
     "selection_note": "完整固定源中新摘录；相同powershell.exe名称对应不同ProcessGuid，3474为更上一代而非直接父进程。",
     "mechanisms": ["cross_batch", "two_stage_missing_parent", "incremental_network_context", "same_image_different_guid"]},
    {"id": DEFAULT_CASE_IDS[1], "title": "Splunk · 迟到父进程与真实网络缺证",
     "dataset_id": "splunk-sysmon-account", "anchor": 2870,
     "batches": [[2870, 2837], [2903, 2932], [2889, 2933, 3002]],
     "questions": [("parent_process", [2889]), ("network_context", [])],
     "selection_note": "完整固定源中新摘录；附近PowerShell网络日志属于另一个GUID，不把同名同时间当成网络关系。",
     "mechanisms": ["cross_batch", "two_stage_missing_parent", "genuine_bounded_negative", "same_image_different_guid"]},
    {"id": DEFAULT_CASE_IDS[2], "title": "OTRF · BITS 原始时间矛盾与分批网络证据",
     "dataset_id": "otrf-bits-transfer", "anchor": 149,
     "batches": [[149, 375], [331, 378, 381], [335, 388, 391, 383]],
     "questions": [("parent_process", []), ("network_context", [378, 388, 391])],
     "selection_note": "既有开发捕获的新披露条件；匹配GUID的网络时间早于进程创建，完整保留上游原始矛盾，不宣称因果或正常时间链。",
     "mechanisms": ["cross_batch", "genuine_bounded_negative", "incremental_network_context", "original_timestamp_inconsistency"]},
    {"id": DEFAULT_CASE_IDS[3], "title": "Splunk · 已知历史父进程分歧回归",
     "dataset_id": "splunk-sysmon-account", "anchor": 4396,
     "batches": [[4396, 4463], [4422, 4383], [4436, 4395]],
     "questions": [("parent_process", [4436]), ("network_context", [])],
     "selection_note": "已知历史失误回归而非盲测；旧审计运行的锚点及父记录与本固定源完整原文逐字段相等。向各组提供同一已保存模型意见片段，非完整API原始响应；不将旧意见记作本轮新分歧。",
     "mechanisms": ["cross_batch", "two_stage_missing_parent", "known_historical_disagreement_regression", "genuine_bounded_negative"]},
)


def _load_selected(dataset_id, numbers):
    """Read additional exact records from already bundled, hash-pinned sources."""
    meta = next((m for m in public_data.catalog()["datasets"] if m["id"] == dataset_id), None)
    if meta is None or not numbers or len(numbers) != len(set(numbers)) or any(type(n) is not int or n < 1 for n in numbers):
        raise ValueError("冻结源或记录清单无效")
    raw = public_data._source(meta)  # Full-file size and SHA checked by pinned metadata.
    selected, count = {}, 0
    requested = set(numbers)
    for number, start, end, original in public_data._source_records(raw, meta["source"]["format"]):
        count = number
        if number not in requested:
            continue
        event = public_data._event(original, meta["source"]["format"])
        normalize(event)
        origin = {"dataset_id": meta["id"], "provider": meta["provider"],
                  "source_url": meta["source_url"], "commit": meta["commit"], "license": meta["license"],
                  "manifest_sha256": meta["manifest_sha256"], "source_file": meta["source"]["file"],
                  "source_sha256": meta["source"]["sha256"], "source_record": number,
                  "source_byte_start": start, "source_byte_end": end,
                  "original_record_sha256": hashlib.sha256(original).hexdigest(),
                  "normalized_sha256": hashlib.sha256(public_data.canonical_bytes(event)).hexdigest(),
                  "original_timestamp": event["TimeCreated"], "original_host": event["Computer"],
                  "timestamp_source": "UtcTime (explicit UTC)" if meta["source"]["format"] == "otrf_jsonl" else "System.TimeCreated.SystemTime",
                  "capture_kind": "public_controlled_lab", "normalization": meta["normalization"],
                  "selection_scope": "v020_preregistered_full_source_excerpt",
                  "in_previous_public_excerpt": number in meta["selection"]["source_records"]}
        selected[number] = {"event": event, "origin": origin}
    if count != meta["source_event_count"] or set(selected) != requested:
        raise ValueError("完整原始文件记录数量或冻结选取记录不符")
    return meta, selected



def _historical_opinion(rows):
    """Verify the archived public run and bind its actual opinion to raw events.

    The old application did not save a full API response body. Only the exact
    committed model-opinion fragment is reused, with that limitation explicit.
    """
    raw = resources.files("agentguard").joinpath(HISTORY_RESOURCE).read_bytes()
    if hashlib.sha256(raw).hexdigest() != HISTORY_SHA256:
        raise ValueError("历史模型意见源文件摘要不一致")
    run = json.loads(raw)
    if (run.get("id") != "91270cce66974f00" or run.get("mode") != "api"
            or run.get("app_version") != "0.10.0" or digest(run) != HISTORY_RUN_DIGEST
            or not verify_bundle(run)["valid"]):
        raise ValueError("历史运行身份或原审计链校验失败")
    evidence = {e["id"]: e for e in run["evidence"]}
    mapping = {"E008": 4396, "E021": 4436}
    for old_id, number in mapping.items():
        if json.loads(evidence[old_id]["content"]["raw"]) != rows[number]["event"]:
            raise ValueError("历史意见对应的锚点或父记录与当前原文不完全一致")
    issue_event = next(e for e in run["events"] if e["seq"] == 19)
    opinion_event = next(e for e in run["events"] if e["seq"] == 21)
    model_event = next(e for e in run["events"] if e["seq"] == 18)
    issue = issue_event["data"]["issue"]
    task = next(t for t in run["collaboration"]["tasks"] if t["id"] == "S001")
    if (issue_event["kind"] != "issue_reviewed" or issue["id"] != "Q001"
            or issue["kind"] != "parent_process" or issue["anchor_ids"] != ["E008"]
            or issue["evidence_ids"] != ["E021"]
            or opinion_event["kind"] != "review_completed"
            or task.get("issue_id") != "Q001" or task.get("evidence_ids") != ["E008", "E021"]
            or task.get("candidate_ids") != ["S001-C01"]
            or model_event["kind"] != "model_response"
            or model_event["data"].get("source") != "api"
            or model_event["data"].get("agent_id") != "critic"):
        raise ValueError("历史模型意见不是指定原问题的真实API复核记录")
    raw_vote = deepcopy(opinion_event["data"]["decisions"][0])
    if (set(raw_vote) != {"candidate_id", "verdict", "reason"}
            or raw_vote["candidate_id"] != "S001-C01" or raw_vote["verdict"] != "reject"
            or raw_vote["reason"] != "E021未提供父进程创建记录，无法确认父子关系"):
        raise ValueError("历史候选意见片段结构或原始含义变化")
    opinion = {"opinion_type": "candidate_vote", "question_id": "Q001", "kind": "parent_process", "anchor_ids": ["E001"],
        "source_run_id": run["id"], "source_run_digest": HISTORY_RUN_DIGEST,
        "source_app_version": run["app_version"], "source_event_seq": opinion_event["seq"],
        "source_event_hash": opinion_event["hash"], "source_vote_digest": digest(raw_vote),
        "source_task_id": "S001", "source_question_id": "Q001",
        "source_model": model_event["data"]["model_returned"],
        "source_model_event_seq": model_event["seq"], "source_model_event_hash": model_event["hash"],
        "raw_vote": raw_vote, "review_excerpt_only": True, "historical_only": True,
        "original_anchor_ids": ["E008"], "original_evidence_ids": ["E021"],
        "scope_note": "已保存的候选拒绝意见片段，非完整API原始响应或问题答案；包装元数据仅定位来源。旧编号不授予当前读取权限，不计作本轮新分歧，不作为事实或评分答案。"}
    proof = {"resource": HISTORY_RESOURCE, "resource_sha256": HISTORY_SHA256,
        "run_digest": HISTORY_RUN_DIGEST, "audit_validated": True,
        "source_record_mapping": [{"original_evidence_id": old_id, "source_record": number,
            "original_record_sha256": rows[number]["origin"]["original_record_sha256"],
            "normalized_sha256": rows[number]["origin"]["normalized_sha256"],
            "full_raw_event_equal": True} for old_id, number in mapping.items()],
        "api_response_body_retained": False,
        "excerpt_location": "events[seq=21].data.decisions[0]",
        "question_binding_location": "collaboration.tasks[id=S001].issue_id=Q001",
        "future_raw_fields_in_model_excerpt": False}
    return opinion, proof


def _derive_frozen_fixture():
    cases = []
    for selection in _SELECTIONS:
        numbers = [n for group in selection["batches"] for n in group]
        meta, rows = _load_selected(selection["dataset_id"], numbers)
        anchor = selection["anchor"]
        questions = []
        for i, (kind, expected) in enumerate(selection["questions"], 1):
            witnesses = []
            for n in numbers:
                if n == anchor:
                    continue
                witness = _raw_relation(kind, rows[anchor]["event"], rows[n]["event"])
                if witness:
                    witnesses.append({"source_record": n, **witness})
            if sorted(expected) != sorted(w["source_record"] for w in witnesses):
                raise ValueError("冻结预期与独立raw字段关系不同：" + selection["id"] + "/" + kind)
            questions.append({"id": "Q%03d" % i, "kind": kind, "question": QUESTIONS[kind],
                "anchor_source_records": [anchor], "expected_source_records": expected,
                "answerable": bool(expected), "witnesses": witnesses})
        stages, available = [], []
        for i, group in enumerate(selection["batches"]):
            available.extend(group)
            stages.append({"id": "batch-%d" % i, "index": i, "label": "第 %d 批原始日志" % (i + 1),
                "source_records": group, "available_source_records": list(available),
                "release_policy": "common_review_barrier", "experimental_arrival_order": True})
        gold_by_stage = [{"stage_id": stage["id"], "stage_index": stage["index"],
            "available_source_records": stage["available_source_records"],
            "questions": [{"question_id": q["id"],
                "expected_source_records": [n for n in q["expected_source_records"] if n in stage["available_source_records"]],
                "answerable_now": any(n in stage["available_source_records"] for n in q["expected_source_records"]),
                "answerable_final": q["answerable"]} for q in questions]}
            for stage in stages]
        row = {"id": selection["id"], "title": selection["title"], "dataset_id": selection["dataset_id"],
            "pool_source_records": numbers, "seed_source_records": selection["batches"][0],
            "questions": questions, "stages": stages, "gold_by_stage": gold_by_stage,
            "provenance": [deepcopy(rows[n]["origin"]) for n in numbers],
            "window_seconds": 300, "scope": SCOPE, "selection_note": selection["selection_note"],
            "mechanisms": selection["mechanisms"],
            "original_source_sha256": meta["source"]["sha256"]}
        if selection["id"] == "splunk-historical-parent-dispute":
            opinion, proof = _historical_opinion(rows)
            row["prior_opinions"] = [opinion]
            row["historical_opinion_proof"] = proof
        row["gold_sha256"] = _digest(row)
        cases.append(row)
    return {"schema_version": 2, "protocol": PROTOCOL,
            "selection_policy": "Predeclared exact unmodified source records, common three-stage delivery barriers, independently recomputed raw field gold; no invented model disagreement or attack truth.",
            "default_case_ids": list(DEFAULT_CASE_IDS), "scope": SCOPE, "cases": cases}


def frozen_spec():
    raw = resources.files("agentguard").joinpath(FIXTURE_RESOURCE).read_bytes()
    if hashlib.sha256(raw).hexdigest() != FIXTURE_SHA256:
        raise ValueError("v020比较实验冻结清单摘要不一致")
    value = json.loads(raw)
    if value != _derive_frozen_fixture():
        raise ValueError("v020原始来源、批次或独立字段关系与冻结清单不一致")
    return value


def build_comparison_cases(case_ids=None):
    spec = frozen_spec()
    requested = list(case_ids) if case_ids is not None else list(DEFAULT_CASE_IDS)
    if len(set(requested)) != len(requested) or not set(requested) <= set(DEFAULT_CASE_IDS):
        raise ValueError("场景必须来自v020冻结清单且不能重复")
    results = []
    for frozen in spec["cases"]:
        if frozen["id"] not in requested:
            continue
        _, known = _load_selected(frozen["dataset_id"], frozen["pool_source_records"])
        rows = [known[n] for n in frozen["pool_source_records"]]
        text = "\n".join(_canonical(r["event"]).decode("utf-8") for r in rows)
        analysis = batch.AnalysisRunner("comparison-v020-" + frozen["id"], {
            "format": "windows_event", "filename": frozen["id"] + ".jsonl", "text": text,
            "window_seconds": 300}).execute()
        if analysis["status"] != "completed" or not batch.verify_analysis(analysis)["valid"]:
            raise ValueError("v020比较原始批次校验失败")
        case = build_case(analysis, selected_ids=[r["id"] for r in analysis["records"]],
                          model_projection_version=CURRENT_PROJECTION_VERSION)
        if len(case["evidence"]) != len(rows):
            raise ValueError("v020冻结证据不得静默省略")
        idmap = {rows[e["content"]["line"]-1]["origin"]["source_record"]: e["id"] for e in case["evidence"]}
        questions = []
        for source_question in frozen["questions"]:
            q = deepcopy(source_question)
            q["anchor_ids"] = [idmap[n] for n in q["anchor_source_records"]]
            q["expected_evidence_ids"] = [idmap[n] for n in q["expected_source_records"]]
            q["witnesses"] = [{**w, "anchor_id": q["anchor_ids"][0], "evidence_id": idmap[w["source_record"]]} for w in q["witnesses"]]
            questions.append(q)
        stages = [{**deepcopy(s), "evidence_ids": [idmap[n] for n in s["source_records"]],
                   "available_evidence_ids": [idmap[n] for n in s["available_source_records"]]}
                  for s in frozen["stages"]]
        gold_by_stage = []
        for sg in frozen["gold_by_stage"]:
            current = deepcopy(sg)
            current["available_evidence_ids"] = [idmap[n] for n in sg["available_source_records"]]
            for q in current["questions"]:
                q["expected_evidence_ids"] = [idmap[n] for n in q["expected_source_records"]]
            gold_by_stage.append(current)
        provenance = {idmap[n]: {**deepcopy(known[n]["origin"]),
                       "delivery_batch_id": next(s["id"] for s in stages if n in s["source_records"]),
                       "delivery_order_kind": "experimental_common_barrier_not_original_arrival"}
                      for n in frozen["pool_source_records"]}
        incident = {"id": "comparison-v020-" + frozen["id"], "title": frozen["title"],
                    "initial_evidence_ids": stages[0]["evidence_ids"], "total_record_count": len(rows)}
        results.append({"id": frozen["id"], "title": frozen["title"], "protocol": PROTOCOL,
            "dataset_id": frozen["dataset_id"], "case": case, "incident": incident,
            "questions": questions, "stages": stages, "gold_by_stage": gold_by_stage,
            "seed_records": deepcopy(rows[:len(stages[0]["evidence_ids"])]), "pool_records": deepcopy(rows),
            "evidence_provenance": provenance, "freeze": {"fixture_sha256": FIXTURE_SHA256, **deepcopy(frozen)},
            "scope": SCOPE,
            **({"prior_opinions": deepcopy(frozen["prior_opinions"])} if frozen.get("prior_opinions") else {})})
    return sorted(results, key=lambda r: requested.index(r["id"]))


def score_answers(fixture, answers, disclosed_evidence_ids=None):
    result = _score_answers(fixture, answers, disclosed_evidence_ids)
    result.update(protocol=PROTOCOL, scope=SCOPE)
    return result


def score_run(fixture, run):
    result = _score_run(fixture, run)
    result.update(protocol=PROTOCOL, scope=SCOPE)
    return result



def _apply_answer_scopes(fixture, answers, score, disclosed, answer_scopes):
    """Tighten model citation support without changing retrieval accounting.

    A record disclosed to another question's worker is not necessarily present
    in this question's last critic request. Missing/malformed individual scopes
    deny citation support; the stage's actual retrieval recall remains intact.
    """
    scopes = answer_scopes if isinstance(answer_scopes, dict) else {}
    submitted = answers if isinstance(answers, list) else []
    for index, question in enumerate(fixture["questions"]):
        ident = question["id"]
        refs = scopes.get(ident, [])
        own_scope = ({r for r in refs if isinstance(r, str)} if isinstance(refs, list) else set()) & disclosed
        rows = [r for r in submitted if isinstance(r, dict) and r.get("question_id", r.get("issue_id")) == ident]
        one = {**fixture, "questions": [question]}
        before = score_answers(one, rows, disclosed)
        after = score_answers(one, rows, own_scope)
        # Shape, missing answers, unknown answers and duplicate accounting in
        # the original whole-stage score are preserved, never cherry-picked.
        for key in ("supported_answered_questions", "supported_citation_count",
                    "unsupported_citation_count", "covered_expected_evidence_count"):
            score["counts"][key] += after["counts"][key] - before["counts"][key]
        score["questions"][index] = {**after["questions"][0],
            "answer_disclosed_evidence_ids": sorted(own_scope)}
    c = score["counts"]
    ratio = lambda n, d: round(n / d, 6) if d else None
    score["metrics"].update(
        citation_precision=ratio(c["supported_citation_count"], c["citation_count"]),
        answerable_question_recall=ratio(c["supported_answered_questions"], c["answerable_questions"]),
        evidence_recall=ratio(c["covered_expected_evidence_count"], c["expected_evidence_count"]),
        factual_question_accuracy=ratio(c["supported_answered_questions"] + c["correct_abstentions"], c["questions"]))
    score["answer_scope_checked"] = True


def score_stages(fixture, stage_readouts):
    """Score actual per-stage answers against only then-arrived raw records.

    Accepts {stage_index, answers, disclosed_evidence_ids} and optional
    answer_disclosed_evidence_ids {question_id: actual request scope}. Missing
    per-answer scopes deny support when that mapping is supplied. Missing or
    duplicate stages remain missing, never select the most favorable observation.
    """
    grouped = {}
    invalid_observations = 0
    stage_indices = {s["id"]: i for i, s in enumerate(fixture["stages"])}
    for row in stage_readouts if isinstance(stage_readouts, list) else []:
        if not isinstance(row, dict):
            invalid_observations += 1
            continue
        index = row.get("stage_index", stage_indices.get(row.get("stage_id")))
        if (type(index) is not int or not 0 <= index < len(fixture["stages"])
                or ("stage_id" in row and stage_indices.get(row["stage_id"]) != index)
                or ("answers" in row and "issue_decisions" in row and row["answers"] != row["issue_decisions"])):
            invalid_observations += 1
            continue
        grouped.setdefault(index, []).append(row)
    output = []
    for index, stage_gold in enumerate(fixture["gold_by_stage"]):
        observations = grouped.get(index, [])
        observation = observations[0] if len(observations) == 1 else {}
        staged_fixture = deepcopy(fixture)
        gold = {q["question_id"]: q for q in stage_gold["questions"]}
        for q in staged_fixture["questions"]:
            q["expected_evidence_ids"] = list(gold[q["id"]]["expected_evidence_ids"])
        available = set(stage_gold["available_evidence_ids"])
        disclosed = set(observation.get("disclosed_evidence_ids", [])) & available
        answers = observation.get("answers", observation.get("issue_decisions", []))
        score = score_answers(staged_fixture, answers, disclosed)
        if "answer_disclosed_evidence_ids" in observation:
            _apply_answer_scopes(staged_fixture, answers, score, disclosed,
                                 observation["answer_disclosed_evidence_ids"])
        contract_errors = observation.get("invalid_contract_answers", [])
        contract_error_count = len(contract_errors) if isinstance(contract_errors, list) else 1
        score["counts"]["invalid_contract_answers"] = contract_error_count
        score["counts"]["invalid_answers"] += contract_error_count
        previous = {q["question_id"]: set(q["expected_evidence_ids"]) for q in fixture["gold_by_stage"][index - 1]["questions"]} if index else {}
        new_expected = {qid: set(q["expected_evidence_ids"]) - previous.get(qid, set()) for qid, q in gold.items()}
        score["counts"]["newly_available_evidence_count"] = sum(len(ids) for ids in new_expected.values())
        score["counts"]["newly_disclosed_expected_evidence_count"] = sum(len(ids & disclosed) for ids in new_expected.values())
        for detail in score["questions"]:
            original = gold[detail["question_id"]]
            detail["answerable_final"] = original["answerable_final"]
            detail["temporarily_missing"] = original["answerable_final"] and not original["answerable_now"]
            detail["permanent_bounded_negative"] = not original["answerable_final"]
            detail["premature_resolution"] = detail["temporarily_missing"] and detail["verdict"] == "addressed"
            detail["correct_pending_abstention"] = detail["temporarily_missing"] and detail["correct_abstention"]
        output.append({"stage_index": index, "stage_id": stage_gold["stage_id"],
                       "valid_observation_count": len(observations), "score": score})
    details = [q for s in output for q in s["score"]["questions"]]
    totals = {key: sum(s["score"]["counts"][key] for s in output) for key in (
        "citation_count", "supported_citation_count", "unsupported_citation_count", "invalid_answers", "invalid_contract_answers", "missing_answers",
        "expected_evidence_count", "covered_expected_evidence_count", "disclosed_expected_evidence_count",
        "newly_available_evidence_count", "newly_disclosed_expected_evidence_count")}
    ratio = lambda n, d: round(n / d, 6) if d else None
    return {"schema_version": 1, "protocol": PROTOCOL, "case_id": fixture["id"], "stages": output,
            "counts": {**totals, "question_stages": len(details), "missing_stage_observations": sum(s["valid_observation_count"] != 1 for s in output),
                       "invalid_stage_observations": invalid_observations,
                       "temporarily_missing_questions": sum(q["temporarily_missing"] for q in details),
                       "correct_pending_abstentions": sum(q["correct_pending_abstention"] for q in details),
                       "premature_resolutions": sum(q["premature_resolution"] for q in details),
                       "correct_question_stages": sum(q["supported_answer"] or q["correct_abstention"] for q in details)},
            "metrics": {
                "stage_citation_precision": ratio(totals["supported_citation_count"], totals["citation_count"]),
                "stage_evidence_recall": ratio(totals["covered_expected_evidence_count"], totals["expected_evidence_count"]),
                "new_arrival_retrieval_recall": ratio(totals["newly_disclosed_expected_evidence_count"], totals["newly_available_evidence_count"]),
                "stage_question_accuracy": ratio(sum(q["supported_answer"] or q["correct_abstention"] for q in details), len(details)),
                "correct_pending_abstention_rate": ratio(sum(q["correct_pending_abstention"] for q in details), sum(q["temporarily_missing"] for q in details)),
                "premature_resolution_rate": ratio(sum(q["premature_resolution"] for q in details), sum(q["temporarily_missing"] for q in details)),
            },
            "note": "每个预注册批次固定分母；尚未到达的关系证据不能用作当时的正确引用。暂时缺证与最终池内确实缺证分别计数。"}
