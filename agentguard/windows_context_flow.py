"""Small, reproducible projections of immutable context provenance for UI/audit."""
from copy import deepcopy


def validate_arrival_batches(case, batches, initial_ids):
    """Validate a trusted, arm-independent replay of unchanged source batches."""
    if not isinstance(batches, list) or not 2 <= len(batches) <= 3:
        raise ValueError("分批调查必须冻结两到三批原始记录")
    known = {e["id"] for e in case["evidence"]}
    seen, names = set(), set()
    result = []
    for index, row in enumerate(batches):
        if not isinstance(row, dict) or not {"id", "evidence_ids"} <= set(row):
            raise ValueError("批次须有固定标识和原始证据清单")
        name, ids = row["id"], row["evidence_ids"]
        if (not isinstance(name, str) or not name or len(name) > 80 or name in names
                or not isinstance(ids, list) or not ids or any(not isinstance(i, str) for i in ids)
                or len(ids) != len(set(ids)) or not set(ids) <= known or seen & set(ids)):
            raise ValueError("批次标识重复、记录越界或重复披露")
        label = row.get("label", name)
        if not isinstance(label, str) or len(label) > 200:
            raise ValueError("批次标签无效")
        # Whitelist metadata: stage gold or expectation fields never travel
        # through the production runtime or its model contexts.
        result.append({"id": name, "label": label, "evidence_ids": list(ids)})
        seen.update(ids)
        names.add(name)
    if seen != known or not set(initial_ids) <= set(result[0]["evidence_ids"]):
        raise ValueError("批次并集须等于冻结原始池，所有初始种子须在首批")
    return result


def context_summary(case):
    context = case.get("context")
    if not context:
        return None
    return {key: deepcopy(context[key]) for key in
            ("scope", "window_seconds", "primary_incident_id", "source_summaries", "coverage") if key in context}


def evidence_origins(case, ids):
    origins = case.get("context", {}).get("evidence_origins", {})
    return {ident: deepcopy(origins[ident]) for ident in ids if ident in origins}


def context_counts(case, ids):
    origins = evidence_origins(case, ids)
    primary = case["source"]["analysis_id"]
    incident = case.get("context", {}).get("primary_incident_id")
    return {"cross_batch_records": sum(o["analysis_id"] != primary for o in origins.values()),
            "cross_incident_records": sum(bool(o.get("incident_id")) and o["incident_id"] != incident for o in origins.values()),
            "source_batches": len({o["analysis_id"] for o in origins.values()})}


def request_provenance(case, ids):
    if not case.get("context"):
        return {}
    return {"evidence_origins": evidence_origins(case, ids), "search_scope": context_summary(case),
            "source_counts": context_counts(case, ids)}
