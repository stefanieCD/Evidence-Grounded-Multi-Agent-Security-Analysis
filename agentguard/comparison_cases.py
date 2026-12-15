"""Frozen, raw-field factual questions for the three-arm investigation study.

The labels concern observable record relationships, not whether an attack took
place. They are independent of Sigma, incident aggregation, the production
relationship query, and all model outputs. The frozen JSON records exact source
coordinates and hashes and is verified again before an experiment can start.
"""
from copy import deepcopy
from datetime import datetime
import hashlib
from importlib import resources
import json
import re

from . import batch, public_data
from .windows_case import build_case, CURRENT_PROJECTION_VERSION

FIXTURE_RESOURCE = "comparison_fixture_v019.json"
FIXTURE_SHA256 = "d26f9ef16e784b2d2b26dbd221c508bbdd29410cb8d214abb5480f63d60c854e"
DEFAULT_CASE_IDS = ("splunk-parent-context", "splunk-account-context",
                    "bits-network-context", "scheduled-task-context")
SCOPE = ("固定公开原始日志子集中的字段关系与证据引用测试；不衡量攻击检出率、"
         "恶意判断准确率或整台主机取证完整性。未找到仅指固定池内缺证。")
KINDS = ("parent_process", "process_activity", "network_context", "account_context")
QUESTIONS = {
    "parent_process": "固定证据池中是否有同主机、300秒内、在锚点之前创建且ProcessGuid等于锚点ParentProcessGuid的实际父进程创建记录？请引用匹配记录；仅有父进程名称或其他活动不能回答此问题。",
    "process_activity": "固定证据池中是否有同主机、300秒内、明确引用锚点ProcessGuid的其他进程活动记录？请引用匹配记录；不推断恶意或完整生命周期。",
    "network_context": "固定证据池中是否有同主机、300秒内、明确引用锚点ProcessGuid的Sysmon网络连接或DNS记录？请引用匹配记录；同时间不同进程不算匹配。",
    "account_context": "固定证据池中是否有同主机、300秒内、TargetDomainName、TargetUserName及解析后TargetSid均一致的其他账户管理事件？请引用匹配记录；该日志没有数值SID，不能声称唯一身份已得到证明。",
}

# Selection was specified before paid execution. Negative questions are not
# manufactured by changing logs; they describe genuinely missing relationships
# within these explicitly bounded, unchanged source subsets.
_SELECTIONS = (
    ("splunk-parent-context", "Splunk · 实际父进程与无匹配网络记录", "splunk-sysmon-account",
     [4422, 4436, 4449, 4462, 4463, 4466, 4480, 4484], 4422,
     [("parent_process", [4436]), ("network_context", [])]),
    ("splunk-account-context", "Splunk · 账户生命周期与相邻账户干扰", "splunk-security-account",
     list(range(3, 13)), 7, [("account_context", [3, 4, 5, 6])]),
    ("netsh-process-context", "OTRF · netsh 活动与缺失父进程", "otrf-netsh-firewall",
     [1732, 1733, 1734, 1735, 1736, 1737, 1851, 1853, 2081, 2209], 1732,
     [("process_activity", [1733, 1734, 1735, 1736, 1737]), ("parent_process", [])]),
    ("bits-network-context", "OTRF · BITS 场景中的进程网络上下文", "otrf-bits-transfer",
     [149, 331, 335, 370, 375, 378, 379, 380, 381, 382, 383, 388, 391], 149,
     [("network_context", [378, 379, 380, 382, 388, 391]), ("parent_process", [])]),
    ("scheduled-task-context", "OTRF · 计划任务进程活动与真实缺证", "otrf-scheduled-task",
     [171, 179, 187, 197, 199, 201, 220, 221, 235], 179,
     [("process_activity", [187, 197, 199, 201, 235]), ("parent_process", [])]),
    ("registry-process-context", "OTRF · 注册表进程活动与无匹配网络记录", "otrf-registry-run-key",
     [30, 51, 200, 202, 204, 206, 4741, 5983, 5984], 204,
     [("process_activity", [30, 51, 200, 202, 206, 4741, 5983, 5984]), ("network_context", [])]),
)


def _canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def _digest(value):
    return hashlib.sha256(_canonical(value)).hexdigest()


def _timestamp(value):
    # Original nanoseconds remain in the frozen record. As in the runtime,
    # bounded comparison is at microsecond precision; no source is rewritten.
    text = re.sub(r"(\.\d{6})\d+(?=Z|[+-]\d{2}:\d{2}$)", r"\1", value)
    dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError("比较实验原始时间必须有明确时区")
    return dt


def _guid_fields(event, stems=("Process", "SourceProcess", "TargetProcess")):
    if event.get("Channel") != "Microsoft-Windows-Sysmon/Operational":
        return []
    result = []
    for stem in stems:
        for suffix in ("Guid", "GUID"):
            name = stem + suffix
            value = event["EventData"].get(name)
            if (isinstance(value, str) and re.fullmatch(r"\{[0-9a-fA-F-]{36}\}", value)
                    and value.strip("{}0-")):
                result.append((name, value))
                break
    return result


def _raw_relation(kind, anchor, candidate):
    """Independently inspect only raw event fields, never detector output."""
    if kind not in KINDS:
        raise ValueError("未登记的关系类型")
    if anchor["Computer"].casefold() != candidate["Computer"].casefold():
        return None
    delta = (_timestamp(candidate["TimeCreated"]) - _timestamp(anchor["TimeCreated"])).total_seconds()
    if abs(delta) > 300:
        return None
    af, cf = anchor["EventData"], candidate["EventData"]
    pairs = []
    if kind == "parent_process":
        if str(candidate["EventID"]) != "1" or delta > 0:
            return None
        pairs = [(left, right) for left, av in _guid_fields(anchor, ("ParentProcess",))
                 for right, cv in _guid_fields(candidate, ("Process",)) if av.casefold() == cv.casefold()]
    elif kind in ("process_activity", "network_context"):
        if kind == "network_context" and str(candidate["EventID"]) not in ("3", "22"):
            return None
        pairs = [(left, right) for left, av in _guid_fields(anchor)
                 for right, cv in _guid_fields(candidate) if av.casefold() == cv.casefold()]
    elif kind == "account_context":
        # This fixture intentionally uses only original Splunk account
        # lifecycle records with resolved TargetSid text, not SID inference.
        if str(anchor["EventID"]) not in ("4720", "4722", "4724", "4738") or str(candidate["EventID"]) not in ("4720", "4722", "4724", "4738"):
            return None
        names = ("TargetDomainName", "TargetUserName", "TargetSid")
        if not all(isinstance(af.get(name), str) and af[name] and isinstance(cf.get(name), str)
                   and af[name].casefold() == cf[name].casefold() for name in names):
            return None
        if af["TargetSid"].casefold() != (af["TargetDomainName"] + "\\" + af["TargetUserName"]).casefold():
            return None
        pairs = [(name, name) for name in names]
    if not pairs:
        return None
    return {"host": anchor["Computer"], "candidate_host": candidate["Computer"],
            "anchor_timestamp": anchor["TimeCreated"], "candidate_timestamp": candidate["TimeCreated"],
            "elapsed_seconds": round(delta, 6), "window_seconds": 300,
            "candidate_event_id": int(candidate["EventID"]),
            "equal_fields": [{"anchor_field": a, "anchor_value": af[a],
                              "candidate_field": b, "candidate_value": cf[b],
                              "comparison": "case_insensitive_equal"} for a, b in pairs]}


def _derive_frozen_fixture():
    """Development-only derivation; runtime requires the committed JSON pin."""
    cases = []
    for ident, title, dataset_id, numbers, seed, question_specs in _SELECTIONS:
        loaded = public_data.load_dataset(dataset_id)
        selected = {r["origin"]["source_record"]: r for r in loaded["records"] if r["origin"]["source_record"] in numbers}
        if sorted(selected) != sorted(numbers):
            raise ValueError("冻结记录编号缺失")
        questions = []
        for index, (kind, expected) in enumerate(question_specs, 1):
            witnesses = []
            for number in numbers:
                if number == seed:
                    continue
                witness = _raw_relation(kind, selected[seed]["event"], selected[number]["event"])
                if witness:
                    witnesses.append({"source_record": number, **witness})
            if sorted(w["source_record"] for w in witnesses) != sorted(expected):
                raise ValueError("独立原文字段复算与预先固定的关系集合不符：" + ident + "/" + kind)
            questions.append({"id": "Q%03d" % index, "kind": kind, "question": QUESTIONS[kind],
                              "anchor_source_records": [seed], "expected_source_records": expected,
                              "witnesses": witnesses, "answerable": bool(expected)})
        row = {"id": ident, "title": title, "dataset_id": dataset_id,
               "pool_source_records": numbers, "seed_source_records": [seed],
               "provenance": [deepcopy(selected[n]["origin"]) for n in numbers],
               "questions": questions, "window_seconds": 300, "scope": SCOPE}
        row["gold_sha256"] = _digest(row)
        cases.append(row)
    return {"schema_version": 1, "selection_policy": "Predeclared exact source record numbers and independently checked raw-field relationships; no model/detector outputs used as gold.",
            "default_case_ids": list(DEFAULT_CASE_IDS), "scope": SCOPE, "cases": cases}


def frozen_spec():
    raw = resources.files("agentguard").joinpath(FIXTURE_RESOURCE).read_bytes()
    if hashlib.sha256(raw).hexdigest() != FIXTURE_SHA256:
        raise ValueError("比较实验冻结事实清单摘要不一致")
    value = json.loads(raw)
    if value != _derive_frozen_fixture():
        raise ValueError("比较实验原始来源或独立事实关系与冻结清单不一致")
    return value


def build_comparison_cases(case_ids=None):
    spec = frozen_spec()
    requested = list(case_ids) if case_ids is not None else [r["id"] for r in spec["cases"]]
    if len(set(requested)) != len(requested) or not set(requested) <= {r["id"] for r in spec["cases"]}:
        raise ValueError("比较场景必须来自冻结清单且不能重复")
    results = []
    for frozen in spec["cases"]:
        if frozen["id"] not in requested:
            continue
        loaded = public_data.load_dataset(frozen["dataset_id"])
        known = {r["origin"]["source_record"]: r for r in loaded["records"]}
        rows = [known[n] for n in frozen["pool_source_records"]]
        text = "\n".join(_canonical(r["event"]).decode("utf-8") for r in rows)
        analysis = batch.AnalysisRunner("comparison-" + frozen["id"], {
            "format": "windows_event", "filename": frozen["id"] + ".jsonl",
            "text": text, "window_seconds": 300}).execute()
        if analysis["status"] != "completed" or not batch.verify_analysis(analysis)["valid"]:
            raise ValueError("比较实验原始批次校验失败")
        case = build_case(analysis, selected_ids=[r["id"] for r in analysis["records"]],
                          model_projection_version=CURRENT_PROJECTION_VERSION)
        if len(case["evidence"]) != len(rows):
            raise ValueError("比较实验不能静默省略预先选定的记录")
        idmap = {rows[e["content"]["line"] - 1]["origin"]["source_record"]: e["id"] for e in case["evidence"]}
        questions = []
        for source_question in frozen["questions"]:
            q = deepcopy(source_question)
            q["anchor_ids"] = [idmap[n] for n in q["anchor_source_records"]]
            q["expected_evidence_ids"] = [idmap[n] for n in q["expected_source_records"]]
            q["witnesses"] = [{**w, "anchor_id": q["anchor_ids"][0], "evidence_id": idmap[w["source_record"]]} for w in q["witnesses"]]
            questions.append(q)
        seed_ids = [idmap[n] for n in frozen["seed_source_records"]]
        incident = {"id": "comparison-" + frozen["id"], "title": frozen["title"],
                    "initial_evidence_ids": seed_ids, "total_record_count": len(rows)}
        results.append({"id": frozen["id"], "title": frozen["title"], "dataset_id": frozen["dataset_id"],
                        "case": case, "incident": incident, "questions": questions,
                        "seed_records": [deepcopy(rows[frozen["pool_source_records"].index(n)]) for n in frozen["seed_source_records"]],
                        "pool_records": deepcopy(rows), "evidence_provenance": {idmap[n]: deepcopy(known[n]["origin"]) for n in frozen["pool_source_records"]},
                        "freeze": {"fixture_sha256": FIXTURE_SHA256, **deepcopy(frozen)}, "scope": SCOPE})
    return sorted(results, key=lambda r: requested.index(r["id"]))


def _ratio(numerator, denominator):
    return round(numerator / denominator, 6) if denominator else None


def score_answers(fixture, answers, disclosed_evidence_ids=None):
    """Score the raw model's structured answers, before production guards.

    Precision is only citation support for the fixed question. Recall includes
    unanswered positives, so returning no claims cannot score as perfect.
    Duplicates are not additional evidence, and invalidate that answer's shape.
    No free-text claim or malware classification is silently scored as true.
    """
    known = {e["id"] for e in fixture["case"]["evidence"]}
    disclosed = known if disclosed_evidence_ids is None else set(disclosed_evidence_ids) & known
    seed = set(fixture["incident"]["initial_evidence_ids"])
    if not isinstance(answers, list):
        answers = []
        input_errors = 1
    else:
        input_errors = 0
    grouped = {}
    question_ids = {q["id"] for q in fixture["questions"]}
    unknown_answers = 0
    for answer in answers:
        ident = answer.get("question_id", answer.get("issue_id")) if isinstance(answer, dict) else None
        if not isinstance(ident, str) or ident not in question_ids:
            unknown_answers += 1
        else:
            grouped.setdefault(ident, []).append(answer)
    details = []
    totals = {"questions": len(question_ids), "answerable_questions": 0, "unanswerable_questions": 0,
              "supported_answered_questions": 0, "correct_abstentions": 0, "false_resolutions": 0,
              "citation_count": 0, "supported_citation_count": 0, "unsupported_citation_count": 0,
              "expected_evidence_count": 0, "covered_expected_evidence_count": 0,
              "seed_available_evidence_count": 0, "disclosed_expected_evidence_count": 0,
              "invalid_answers": input_errors + unknown_answers, "missing_answers": 0,
              "duplicate_answers": 0, "duplicate_citations": 0}
    for q in fixture["questions"]:
        expected = set(q["expected_evidence_ids"])
        submitted = grouped.get(q["id"], [])
        row = submitted[0] if submitted else {}
        refs = row.get("evidence_ids", [])
        strings = [x for x in refs if isinstance(x, str)] if isinstance(refs, list) else []
        unique = set(strings)
        duplicates = len(strings) - len(unique)
        shape = (len(submitted) == 1 and row.get("verdict") in ("addressed", "unresolved")
                 and isinstance(refs, list) and len(strings) == len(refs) and not duplicates)
        supported = unique & expected & disclosed
        unsupported = unique - supported
        addressed = row.get("verdict") == "addressed"
        correct = bool(shape and addressed and expected and supported and not unsupported)
        abstention = bool(shape and not expected and row.get("verdict") == "unresolved" and not unique)
        false_resolution = bool(not expected and addressed)
        totals["answerable_questions" if expected else "unanswerable_questions"] += 1
        totals["supported_answered_questions"] += int(correct)
        totals["correct_abstentions"] += int(abstention)
        totals["false_resolutions"] += int(false_resolution)
        totals["citation_count"] += len(unique)
        totals["supported_citation_count"] += len(supported)
        totals["unsupported_citation_count"] += len(unsupported)
        totals["expected_evidence_count"] += len(expected)
        totals["covered_expected_evidence_count"] += len(supported) if shape and addressed else 0
        totals["seed_available_evidence_count"] += len(expected & seed)
        totals["disclosed_expected_evidence_count"] += len(expected & disclosed)
        totals["invalid_answers"] += int(bool(submitted) and not shape)
        totals["missing_answers"] += int(not submitted)
        totals["duplicate_answers"] += max(0, len(submitted) - 1)
        totals["duplicate_citations"] += duplicates
        details.append({"question_id": q["id"], "kind": q["kind"], "answerable": bool(expected),
                        "verdict": row.get("verdict", "missing"), "valid_shape": shape,
                        "supported_answer": correct, "correct_abstention": abstention,
                        "false_resolution": false_resolution, "expected_evidence_ids": sorted(expected),
                        "cited_evidence_ids": sorted(unique), "supported_evidence_ids": sorted(supported),
                        "unsupported_evidence_ids": sorted(unsupported), "missing": not submitted})
    metrics = {
        "citation_precision": _ratio(totals["supported_citation_count"], totals["citation_count"]),
        "answerable_question_recall": _ratio(totals["supported_answered_questions"], totals["answerable_questions"]),
        "evidence_recall": _ratio(totals["covered_expected_evidence_count"], totals["expected_evidence_count"]),
        "correct_abstention_rate": _ratio(totals["correct_abstentions"], totals["unanswerable_questions"]),
        "false_resolution_rate": _ratio(totals["false_resolutions"], totals["unanswerable_questions"]),
        "disclosed_evidence_recall": _ratio(totals["disclosed_expected_evidence_count"], totals["expected_evidence_count"]),
        "enrichment_recall_gain": _ratio(totals["disclosed_expected_evidence_count"] - totals["seed_available_evidence_count"], totals["expected_evidence_count"]),
        "factual_question_accuracy": _ratio(totals["supported_answered_questions"] + totals["correct_abstentions"], totals["questions"]),
    }
    return {"schema_version": 1, "scope": SCOPE, "case_id": fixture["id"],
            "gold_sha256": fixture["freeze"]["gold_sha256"], "counts": totals,
            "metrics": metrics, "questions": details,
            "disclosure_checked": disclosed_evidence_ids is not None,
            "note": "无引用时引用准确率为null而非100%；缺答、错误关系、未知引用和未披露引用不会被算作有效解答。"}


def score_run(fixture, run):
    """Production committed outcomes, explicitly separate from raw model score."""
    investigation = run.get("collaboration", {}).get("investigation", {})
    answers = []
    for question in fixture["questions"]:
        matches = [q for q in investigation.get("issues", []) if q.get("kind") == question["kind"]
                   and set(q.get("anchor_ids", [])) == set(question["anchor_ids"])]
        for issue in matches:
            review = issue.get("review", {})
            # A queued question or failed task is not a substantive abstention.
            # Only an actual model verdict or a completed host relationship
            # lookup may supply the production outcome in this secondary score.
            if (issue.get("status") not in ("resolved", "unresolved")
                    or review.get("source") not in ("model", "host_relation")
                    or review.get("status") != ("addressed" if issue.get("status") == "resolved" else "unresolved")):
                continue
            answers.append({"question_id": question["id"],
                            "verdict": "addressed" if issue.get("status") == "resolved" else "unresolved",
                            "evidence_ids": review.get("evidence_ids", []), "source": review.get("source")})
    disclosed = investigation.get("coverage", {}).get("disclosed_evidence_ids", [])
    result = score_answers(fixture, answers, disclosed)
    result["measurement"] = "committed_production_outcomes_after_guards_not_raw_model_accuracy"
    result["review_sources"] = [r.get("source") for r in answers]
    return result
