"""Independent interface-level checks; no internal detection/label functions.

Only ``request`` enters AnalysisRunner. Expected labels remain in this module's
caller and the frozen dataset. This measures expectation conformance, not attack
accuracy or human/third-party certification.
"""

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys


HERE = Path(__file__).resolve().parent
PROJECT = HERE.parents[1]
PUBLIC_SHA256 = "1e4912727fa88245113d41b16a0cd25ceadba7f931e1c406542885b91254264f"
SYNTHETIC_SHA256 = "a3668826261d0464b2bf58f36a84f19a23524a70ead59a58f294da46b2d960a6"


def load_inputs():
    dataset_bytes = (HERE / "synthetic-boundaries.json").read_bytes()
    raw = (HERE / "OpenSSH_2k.log").read_bytes()
    if hashlib.sha256(dataset_bytes).hexdigest() != SYNTHETIC_SHA256:
        raise ValueError("frozen synthetic dataset hash mismatch")
    if hashlib.sha256(raw).hexdigest() != PUBLIC_SHA256:
        raise ValueError("fixed public-source hash mismatch")
    dataset = json.loads(dataset_bytes)
    return dataset, raw


def _common_checks(run):
    errors = []
    if not isinstance(run, dict):
        return ["run is not an object"]
    if run.get("status") != "completed":
        errors.append("run status is not completed: " + str(run.get("status")))
    if not isinstance(run.get("audit"), dict) or run["audit"].get("valid") is not True:
        errors.append("audit.valid is not true")
    for key in ("records", "templates", "detections", "correlations"):
        if not isinstance(run.get(key), list):
            errors.append(key + " is not a list")
    return errors


def score_synthetic(case, run):
    """Compare an output with explicit frozen expected values, without inference."""
    errors = _common_checks(run)
    result = run if isinstance(run, dict) else {}
    records = result.get("records", [])
    correlations = result.get("correlations", [])
    records = records if isinstance(records, list) else []
    correlations = correlations if isinstance(correlations, list) else []
    actual = []
    for item in correlations:
        if not isinstance(item, dict) or not isinstance(item.get("rule_id"), str):
            errors.append("malformed correlation rule_id")
        else:
            actual.append(item["rule_id"])
    expected = case["truth"]["expected_rule_ids"]
    if sorted(set(actual)) != sorted(expected):
        errors.append("correlation rule set differs from frozen expectation")
    if len(correlations) != case["truth"]["expected_correlation_count"]:
        errors.append("correlation count differs from first-window-per-group expectation")
    if len(records) != case["truth"]["expected_record_count"]:
        errors.append("record count differs from supplied synthetic records")
    return {
        "case_id": case["id"],
        "title": case["title"],
        "expected_rule_ids": expected,
        "actual_rule_ids": sorted(actual),
        "expected_correlation_count": case["truth"]["expected_correlation_count"],
        "actual_correlation_count": len(correlations),
        "expected_record_count": case["truth"]["expected_record_count"],
        "actual_record_count": len(records),
        "status": result.get("status"),
        "audit_valid": isinstance(result.get("audit"), dict) and result["audit"].get("valid") is True,
        "passed": not errors,
        "errors": errors,
    }


def score_public(run):
    """Check scale/preservation and unavailable-time semantics, not risk labels."""
    errors = _common_checks(run)
    result = run if isinstance(run, dict) else {}
    records = result.get("records", [])
    clusters = result.get("templates", [])
    correlations = result.get("correlations", [])
    records = records if isinstance(records, list) else []
    clusters = clusters if isinstance(clusters, list) else []
    correlations = correlations if isinstance(correlations, list) else []
    if len(records) != 2000:
        errors.append("public log did not retain all 2000 input records")
    # The source has only classic syslog times, independently inspected before
    # running this system. No invented year/timezone may enable correlations.
    if correlations:
        errors.append("time-window correlations produced despite missing source year/timezone")
    assigned = []
    for cluster in clusters:
        if not isinstance(cluster, dict) or not isinstance(cluster.get("line_ids"), list):
            errors.append("malformed template line_ids")
            continue
        ids = cluster["line_ids"]
        if cluster.get("count") != len(ids):
            errors.append("template count does not match its original line membership")
        assigned.extend(ids)
    if any(type(number) is not int for number in assigned):
        errors.append("template line IDs are not integers")
    elif sorted(assigned) != list(range(1, 2001)):
        errors.append("template memberships do not partition all 2000 input lines")
    return {
        "source": "Loghub OpenSSH 2k at fixed upstream commit",
        "source_sha256": PUBLIC_SHA256,
        "source_bytes": 225216,
        "source_lines": 2000,
        "actual_record_count": len(records),
        "template_count": len(clusters),
        "template_member_count": len(assigned),
        "time_window_correlation_count": len(correlations),
        "status": result.get("status"),
        "audit_valid": isinstance(result.get("audit"), dict) and result["audit"].get("valid") is True,
        "passed": not errors,
        "errors": errors,
        "interpretation": "Parsing-scale and traceability check; no official security labels used. Zero time-window correlations reflects unavailable absolute time, not absence of risk.",
    }


def run_validation():
    # The only runtime dependency is its public execution entry point. Rule
    # functions, date normalization and model outputs never generate our truth.
    if str(PROJECT) not in sys.path:
        sys.path.insert(0, str(PROJECT))
    from agentguard.batch import AnalysisRunner

    dataset, raw = load_inputs()
    outputs, scored = [], []
    for case in dataset["cases"]:
        request = json.loads(json.dumps(case["request"]))
        run = AnalysisRunner("independent-" + case["id"], request).execute()
        outputs.append({"case_id": case["id"], "run": run})
        scored.append(score_synthetic(case, run))
    request = {"filename": "OpenSSH_2k.log", "text": raw.decode("utf-8"),
               "format": "syslog", "window_seconds": 300, "threshold": 5}
    public_run = AnalysisRunner("independent-public-openssh-2k", request).execute()
    public_score = score_public(public_run)
    summary = {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scope": "Public-data parsing-scale validation and independently authored synthetic boundary tests; not human-labeled accuracy or third-party certification.",
        "synthetic_dataset_sha256": SYNTHETIC_SHA256,
        "synthetic": {"case_count": len(scored), "passed_count": sum(item["passed"] for item in scored),
                      "failed_count": sum(not item["passed"] for item in scored), "cases": scored},
        "public_parse_scale": public_score,
        "all_passed": all(item["passed"] for item in scored) and public_score["passed"],
    }
    results = {"schema_version": 1, "synthetic_dataset_sha256": SYNTHETIC_SHA256,
               "public_source_sha256": PUBLIC_SHA256, "synthetic_runs": outputs, "public_run": public_run}
    return summary, results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=HERE)
    args = parser.parse_args()
    summary, results = run_validation()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for name, value in (("summary.json", summary), ("results.json", results)):
        (args.output_dir / name).write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"synthetic_passed": summary["synthetic"]["passed_count"],
                      "synthetic_cases": summary["synthetic"]["case_count"],
                      "public_parse_scale": summary["public_parse_scale"],
                      "all_passed": summary["all_passed"]}, ensure_ascii=False))
    return 0 if summary["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
