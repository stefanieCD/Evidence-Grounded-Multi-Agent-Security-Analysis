"""Read-only public Windows capture validation through AnalysisRunner.

Frozen source facts, field probes and selected EventID-rule counts are independent
of the runtime parser/matcher. Sysmon events are not assigned blanket malicious
labels. Only original native XML is supplied to the public execution API.
"""

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
MANIFEST_SHA = "af42247f64701c64b132fa2322941ceb6e7a68b7673b2d21f775d876f33cdf43"
EXPECTATIONS_SHA = "33aa9f4d0fbb0e02a9f3bfe02d4e6c4f2d38f118d5b68ec2e44fd54534a6aa80"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def load_inputs():
    manifest_bytes = (HERE / "source-manifest.json").read_bytes()
    expected_bytes = (HERE / "expectations.json").read_bytes()
    if sha(manifest_bytes) != MANIFEST_SHA or sha(expected_bytes) != EXPECTATIONS_SHA:
        raise ValueError("frozen manifest or expectations changed")
    manifest, expected = json.loads(manifest_bytes), json.loads(expected_bytes)
    for item in manifest["metadata_files"]:
        if sha((HERE / item["local_path"]).read_bytes()) != item["sha256"]:
            raise ValueError("source metadata/license changed: " + item["local_path"])
    for case in expected["cases"]:
        if sha((HERE / case["file"]).read_bytes()) != case["sha256"]:
            raise ValueError("frozen capture changed: " + case["file"])
    # Full 11 MB upstream data is optional in a small distribution, but when it
    # is present verify its exact bytes and the byte-for-byte excerpt relation.
    excerpt = manifest["excerpt"]
    full = HERE / excerpt["source_file"]
    if full.exists():
        data = full.read_bytes()
        if sha(data) != excerpt["source_sha256"]:
            raise ValueError("full upstream Sysmon source changed")
        start, end = excerpt["source_byte_range_0based_half_open"]
        if data[start:end] != (HERE / excerpt["local_path"]).read_bytes():
            raise ValueError("Sysmon excerpt is not the frozen contiguous source bytes")
    return manifest, expected


def score_case(case, result):
    errors = []
    records = result.get("records", [])
    original = (HERE / case["file"]).read_bytes().decode("utf-8")
    adapter = result.get("provenance", {}).get("import_adapter", {})
    normalized = result.get("input_text", "")
    if (adapter.get("original_format") != "windows_xml"
            or adapter.get("original_text") != original
            or adapter.get("original_sha256") != case["sha256"]
            or adapter.get("normalized_sha256") != sha(normalized.encode("utf-8"))
            or adapter.get("event_count") != case["expected_event_count"]):
        errors.append("import provenance does not bind the original XML and normalized view")
    line_map = adapter.get("line_map", [])
    view_lines = normalized.splitlines()
    mapping_checks, previous_end = 0, 0
    if len(line_map) != case["expected_event_count"] or len(view_lines) != len(records):
        errors.append("original XML mapping / normalized-view count differs")
    for index, item in enumerate(line_map, 1):
        try:
            start, end = item["char_start"], item["char_end"]
            if not (type(start) is int and type(end) is int and previous_end <= start < end <= len(original)):
                raise ValueError("invalid source range")
            fragment = original[start:end]
            element = ET.fromstring(fragment)
            if element.tag.rsplit("}", 1)[-1] != "Event":
                raise ValueError("mapped element is not an Event")
            if (item["event"] != index or item["sha256"] != sha(fragment.encode("utf-8"))
                    or item["start_line"] != original.count("\n", 0, start) + 1
                    or item["end_line"] != original.count("\n", 0, end) + 1):
                raise ValueError("mapping content / line positions differ")
            source_id = next(e.text for e in element.iter() if e.tag.rsplit("}", 1)[-1] == "EventRecordID")
            if (str(records[index - 1]["fields"]["EventRecordID"]) != source_id
                    or records[index - 1]["raw"] != view_lines[index - 1]):
                raise ValueError("mapped XML event and normalized record disagree")
            previous_end = end
            mapping_checks += 1
        except (KeyError, IndexError, TypeError, ValueError, StopIteration, ET.ParseError) as exc:
            errors.append("event {} source mapping failed: {}".format(index, exc))
    if result.get("status") != "completed":
        errors.append("run did not complete: " + str(result.get("status")))
    if not isinstance(result.get("audit"), dict) or result["audit"].get("valid") is not True:
        errors.append("audit.valid is not true")
    actual_counts = dict(Counter(str(record.get("fields", {}).get("EventID")) for record in records))
    if len(records) != case["expected_event_count"]:
        errors.append("event count differs from original XML")
    if actual_counts != case["expected_event_id_counts"]:
        errors.append("EventID distribution differs from original XML")
    providers = dict(Counter(record.get("fields", {}).get("Provider_Name") for record in records))
    if providers != case["expected_provider_counts"]:
        errors.append("provider distribution differs from original XML")
    field_checks = 0
    for probe in case["field_probes"]:
        index = probe["input_event_index_1based"]
        if index > len(records):
            errors.append("missing field-probe input event " + str(index))
            continue
        record = records[index - 1]
        fields = record.get("fields", {})
        for key, value in {"EventID": probe["EventID"], "EventRecordID": probe["EventRecordID"], "Provider_Name": probe["Provider_Name"], **probe["fields"]}.items():
            field_checks += 1
            actual = fields.get(key)
            if (str(actual) if key in ("EventID", "EventRecordID") else actual) != value:
                errors.append("event {} field {} differs from frozen XML value".format(index, key))
        if record.get("host") != probe["Computer"]:
            errors.append("event {} Computer/host differs from original XML".format(index))
        if index <= len(view_lines):
            view = json.loads(view_lines[index - 1])
            field_checks += 1
            if view.get("TimeCreated") != probe["SystemTime"]:
                errors.append("event {} original time precision was lost from JSON evidence view".format(index))

    selected_counts = {}
    if case["expected_named_rule_counts"] is not None:
        for rule_id, expected_count in case["expected_named_rule_counts"].items():
            findings = [item for item in result.get("detections", []) if item.get("rule_id") == rule_id]
            selected_counts[rule_id] = sum(item.get("match_count", 0) for item in findings)
            if selected_counts[rule_id] != expected_count:
                errors.append("selected Security rule {} count differs from frozen expectation".format(rule_id))
            for finding in findings:
                if finding.get("match_count") != len(finding.get("evidence_ids", [])):
                    errors.append("selected rule count and evidence references disagree: " + rule_id)

    entity_checks = 0
    if case["entity_probe"] is not None:
        entity = case["entity_probe"]
        actual_links = []
        for index, record in enumerate(records, 1):
            fields = record.get("fields", {})
            for key in ("ProcessGuid", "SourceProcessGUID", "TargetProcessGUID", "ParentProcessGuid"):
                value = fields.get(key)
                if isinstance(value, str) and value.lower() == entity["process_guid"].lower():
                    actual_links.append({"input_event_index_1based": index, "EventID": str(fields.get("EventID")), "field": key})
        entity_checks = len(actual_links)
        if actual_links != entity["matching_raw_fields"]:
            errors.append("process-identifier links differ from frozen original-field relationships")

    return {"case_id": case["id"], "file": case["file"], "source_sha256": case["sha256"],
            "expected_events": case["expected_event_count"], "actual_events": len(records),
            "event_id_counts": actual_counts, "provider_counts": providers,
            "selected_rule_match_counts": selected_counts, "field_value_checks": field_checks,
            "original_xml_event_mapping_checks": mapping_checks,
            "entity_link_checks": entity_checks, "audit_valid": result.get("audit", {}).get("valid") is True,
            "status": result.get("status"), "passed": not errors, "errors": errors,
            "scope": "Controlled-capture parsing, preserved fields, selected rule predicates and process-identifier links; not attack accuracy."}


def validate():
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from agentguard.batch import AnalysisRunner

    manifest, expectations = load_inputs()
    results, scores = [], []
    for case in expectations["cases"]:
        source = (HERE / case["file"]).read_bytes()
        request = {"filename": Path(case["file"]).name, "text": source.decode("utf-8"),
                   "format": "windows_xml", "window_seconds": 300, "threshold": 5}
        run = AnalysisRunner("independent-v05-" + case["id"], request).execute()
        results.append({"case_id": case["id"], "run": run})
        scores.append(score_case(case, run))
    summary = {"version": 1, "generated_at": datetime.now(timezone.utc).isoformat(),
               "dataset": manifest["dataset_id"], "upstream_commit": manifest["commit"],
               "expectations_sha256": EXPECTATIONS_SHA, "cases": scores,
               "passed_count": sum(item["passed"] for item in scores), "case_count": len(scores),
               "all_passed": all(item["passed"] for item in scores),
               "scope": "Public controlled-laboratory Windows captures; no attack scripts executed, no human-label or third-party accuracy claim."}
    return summary, {"version": 1, "expectations_sha256": EXPECTATIONS_SHA, "runs": results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=HERE)
    args = parser.parse_args()
    summary, results = validate()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for name, item in (("summary.json", summary), ("results.json", results)):
        (args.output_dir / name).write_text(json.dumps(item, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if summary["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
