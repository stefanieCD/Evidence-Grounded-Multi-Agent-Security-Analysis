"""Read-only measurements from actual staged investigation events.

No model calls or expected answers are used here. Stage answers are selected by
the last request for each question within that stage, including failed/missing
answers; they are never selected by correctness or copied from a later batch.
"""
from copy import deepcopy
from datetime import datetime


def _relative_ms(timestamp, start):
    try:
        return round(max(0, (datetime.fromisoformat(timestamp.replace("Z", "+00:00")) -
                             datetime.fromisoformat(start.replace("Z", "+00:00"))).total_seconds() * 1000), 2)
    except (TypeError, ValueError, AttributeError):
        return None


def mechanism_projection(run):
    collab = run.get("collaboration", {})
    investigation = collab.get("investigation", {})
    events = run.get("events", [])
    tasks = {t["id"]: t for t in collab.get("tasks", [])}
    trace, active_requests, http_peak = [], set(), 0
    stage_id, stage_index = None, None
    kinds = {"evidence_batch_arrived", "batch_questions_reopened", "evidence_requested",
             "evidence_received", "evidence_unavailable", "task_started", "task_finished",
             "review_completed", "issue_reviewed", "model_candidate_disagreement",
             "evidence_review_disagreement", "followup_started", "followup_completed",
             "followup_stopped", "evidence_batch_reviewed", "review_fallback",
             "comparison_prior_opinion",
             "comparison_raw_failure", "model_call", "model_response", "model_error"}
    for event in events:
        data = event.get("data", {})
        kind = event.get("kind")
        request_key = (data.get("invocation_id"), data.get("attempt"))
        if kind == "model_call" and request_key[0]:
            active_requests.add(request_key)
            http_peak = max(http_peak, len(active_requests))
        elif kind in ("model_response", "model_error"):
            active_requests.discard(request_key)
        if kind == "evidence_batch_arrived":
            stage_id, stage_index = data.get("stage_id"), data.get("stage_index")
        if kind not in kinds:
            continue
        request = data.get("request", {})
        issue = data.get("issue", {})
        followup = data.get("followup", {})
        task_id = data.get("task_id")
        task = tasks.get(task_id, {})
        ids = (data.get("arrived_evidence_ids") or data.get("evidence_ids") or
               request.get("evidence_ids") or followup.get("new_evidence_ids") or
               issue.get("evidence_ids") or task.get("evidence_ids") or [])
        row = {"seq": event.get("seq"), "type": kind, "timestamp": event.get("timestamp"),
               "relative_ms": _relative_ms(event.get("timestamp"), run.get("created_at")),
               "stage_id": data.get("stage_id", request.get("stage_id", stage_id)),
               "stage_index": data.get("stage_index", request.get("stage_index", stage_index)),
               "batch_id": data.get("batch_id", request.get("batch_id", stage_id)),
               "round": data.get("round", request.get("round", followup.get("round"))),
               "agent": data.get("agent_id") or event.get("actor"), "task_id": task_id,
               "question_id": data.get("issue_id") or request.get("issue_id") or issue.get("id"),
               "evidence_ids": list(ids), "summary": event.get("message", ""),
               "status": data.get("status") or event.get("status"),
               "event_hash": event.get("hash")}
        if data.get("arrival_provenance"):
            row["provenance"] = deepcopy(data["arrival_provenance"])
        if kind in ("model_candidate_disagreement", "evidence_review_disagreement"):
            row["details"] = {k: deepcopy(v) for k, v in data.items() if k != "investigation"}
        if kind == "comparison_prior_opinion":
            row["details"] = deepcopy(data)
        trace.append(row)
    reviews = [r for r in collab.get("review", {}).get("rounds", []) if r.get("source") == "model"]
    return {"trace": trace, "metrics": {
        "peak_parallel": collab.get("metrics", {}).get("peak_parallel", 0),
        "http_peak_parallel": http_peak,
        "enrichment_rounds": len(investigation.get("evidence_requests", [])),
        "disagreement_count": sum(e.get("kind") == "model_candidate_disagreement" for e in events),
        "evidence_disagreement_count": sum(e.get("kind") == "evidence_review_disagreement" for e in events),
        "re_review_rounds": max(0, len(reviews) - 1),
        "stages_arrived": sum(e.get("kind") == "evidence_batch_arrived" for e in events),
        "stages_reviewed": sum(e.get("kind") == "evidence_batch_reviewed" for e in events),
    }}


def stage_observations(fixture, run):
    """One deterministic observation per closed stage, with per-answer scopes."""
    events = run.get("events", [])
    questions = [q["id"] for q in fixture["questions"]]
    raw_stages, production_stages = [], []
    for close in events:
        if close.get("kind") != "evidence_batch_reviewed":
            continue
        data = close["data"]
        index = data.get("stage_index")
        selected = {}
        for event in events:
            value = event.get("data", {})
            if (event.get("seq", 0) >= close["seq"] or
                    event.get("kind") not in ("comparison_raw_response", "comparison_raw_failure") or
                    value.get("stage_index") != index or value.get("question_phase") != "final" or
                    value.get("role") != "critic"):
                continue
            for ident in value.get("required_issue_decision_ids", []):
                if ident in questions:
                    selected[ident] = event
        answers, scopes, origins, contract_errors = [], {}, {}, []
        for ident in questions:
            event = selected.get(ident)
            if event is None:
                scopes[ident] = []
                continue
            value = event["data"]
            response = value.get("response", {})
            rows = response.get("issue_decisions", []) if isinstance(response, dict) else []
            if isinstance(rows, list):
                # Keep every duplicate of this question; the independent
                # scorer must reject duplicates, not select a favourable one.
                answers.extend(deepcopy(row) for row in rows if isinstance(row, dict) and row.get("issue_id") == ident)
            scopes[ident] = list(value.get("request_evidence_ids", []))
            origins[ident] = {"event_seq": event["seq"], "event_hash": event.get("hash"),
                              "response_digest": value.get("response_digest"),
                              "kind": event["kind"], "review_cycle": value.get("review_cycle")}
        # Unknown IDs in a selected response remain invalid instead of being
        # removed as if the response had followed its requested contract.
        unique_events = {e["seq"]: e for e in selected.values()}
        for event in unique_events.values():
            response = event["data"].get("response", {})
            rows = response.get("issue_decisions", []) if isinstance(response, dict) else []
            if isinstance(rows, list):
                answers.extend(deepcopy(row) for row in rows
                               if not isinstance(row, dict) or row.get("issue_id") not in questions)
                required = set(event["data"].get("required_issue_decision_ids", []))
                contract_errors.extend({"event_seq": event["seq"],
                    "required_issue_decision_ids": sorted(required), "answer": deepcopy(row)}
                    for row in rows if isinstance(row, dict) and row.get("issue_id") in questions
                    and row.get("issue_id") not in required)
        base = {"stage_index": index, "stage_id": data.get("stage_id"),
                "disclosed_evidence_ids": list(data.get("disclosed_evidence_ids", [])),
                "closing_event_seq": close["seq"], "closing_event_hash": close.get("hash")}
        raw_stages.append({**base, "answers": answers, "answer_disclosed_evidence_ids": scopes,
                           "answer_origins": origins, "invalid_contract_answers": contract_errors,
                           "selection_policy": "last_actual_request_for_each_question_within_stage_including_failures"})
        guarded = []
        for issue in data.get("issue_results", []):
            review = issue.get("review", {})
            if review.get("source") == "model":
                guarded.append({"issue_id": issue["id"], "verdict": review.get("status"),
                                "evidence_ids": list(review.get("evidence_ids", [])), "reason": review.get("reason", "")})
        production_stages.append({**base, "answers": guarded,
                                  "selection_policy": "actual_committed_model_review_only_no_host_answer_substitution"})
    return raw_stages, production_stages
