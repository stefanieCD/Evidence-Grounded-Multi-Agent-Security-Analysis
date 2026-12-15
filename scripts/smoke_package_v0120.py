"""Isolated v0.12 zipapp acceptance using an unchanged public capture.

Runs only deterministic demo analysis with Hayabusa skipped. A child-process
audit hook blocks outbound network connections even if the implementation
accidentally attempts one; all credentials used here are invented fixtures.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "output/协证卫士_v0.12.0.pyz"
REPORT = ROOT / "output/v0.12.0/package-validation.json"
EXPECTED_VERSION = "0.12.0"
QWEN = "Qwen/Qwen3.5-35B-A3B"
GLM = "zai-org/GLM-5.3-Flash"
FIXTURE_KEY = "offline-package-smoke-fixture-key-not-a-real-secret"

# runpy executes the actual packaged __main__, with its packaged import path.
# Bind/listen/accept are intentionally allowed; outbound connect is not.
GUARDED_LAUNCH = r"""
import json, os, runpy, sys
attempts = os.environ['PACKAGE_SMOKE_NETWORK_LOG']
def audit(event, args):
    blocked = event == 'socket.connect'
    if event == 'socket.getaddrinfo':
        blocked = args[0] not in ('127.0.0.1', '::1', 'localhost', None)
    if blocked:
        with open(attempts, 'a', encoding='utf-8') as stream:
            stream.write(json.dumps({'event': event}) + '\n')
        raise PermissionError('Packaged acceptance prohibits outbound networking')
sys.addaudithook(audit)
archive = sys.argv.pop(1)
sys.argv[0] = archive
runpy.run_path(archive, run_name='__main__')
"""


def main():
    checks = []

    def check(name, condition):
        if not condition:
            raise AssertionError(name)
        checks.append(name)

    with zipfile.ZipFile(APP) as archive:
        names = archive.namelist()
        check("context_routing_and_audit_packaged", all("agentguard/"+name in names for name in (
            "windows_context.py", "windows_incidents.py", "windows_adaptive.py",
            "windows_investigation_audit.py", "model_routing.py", "windows_delta.py", "live_cases.py")))
        check("personal_settings_excluded", not any(".data/" in n or n.endswith("settings.json") for n in names))
        check("licenses_preserved", "agentguard/third_party/hayabusa/LICENSE.txt" in names)

    manifest = json.loads((ROOT / "evaluation/v05/source-manifest.json").read_text())
    raw = (ROOT / "evaluation/v05/raw/sysmon-account-create-4201-4700.xml").read_bytes()
    check("pinned_public_capture_hash", hashlib.sha256(raw).hexdigest() == manifest["excerpt"]["sha256"])
    text = raw.decode("utf-8")
    pattern = r"<Event(?=[\s>])[^>]*>.*?</Event\s*>"
    captured_events = re.findall(pattern, text, re.DOTALL)
    check("exactly_500_complete_public_events", len(captured_events) == 500 and not re.sub(pattern, "", text, flags=re.DOTALL).strip())

    with tempfile.TemporaryDirectory(prefix="agentguard-v0120-") as folder:
        data_dir = Path(folder) / "empty-data"
        data_dir.mkdir()
        check("empty_data_directory", not list(data_dir.iterdir()))
        network_log = Path(folder) / "blocked-network.jsonl"
        error_log = Path(folder) / "server-stderr.log"
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        base = "http://127.0.0.1:" + str(port)
        # No inherited API credentials, model choices, endpoint, or data path.
        environment = {key: value for key, value in os.environ.items() if not key.startswith("AGENTGUARD_")}
        environment["PACKAGE_SMOKE_NETWORK_LOG"] = str(network_log)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        process = None
        boot = None

        def get(path):
            with opener.open(base+path, timeout=30) as response:
                return json.load(response)

        def post(path, body):
            request = urllib.request.Request(base+path, json.dumps(body).encode(),
                {"Content-Type": "application/json", "X-CSRF-Token": boot["csrf_token"]}, method="POST")
            with opener.open(request, timeout=45) as response:
                return json.load(response)

        def stop():
            nonlocal process
            if process is not None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
                process = None

        def start():
            nonlocal process, boot
            with error_log.open("ab") as errors:
                process = subprocess.Popen([sys.executable, "-c", GUARDED_LAUNCH, str(APP),
                    "--port", str(port), "--data-dir", str(data_dir), "--no-browser"],
                    env=environment, cwd=folder, stdout=subprocess.DEVNULL, stderr=errors)
            deadline = time.monotonic()+20
            while time.monotonic() < deadline:
                try:
                    boot = get("/api/bootstrap")
                    return
                except OSError:
                    if process.poll() is not None:
                        # Never print arbitrary server logs, which could contain
                        # configuration. The temporary log is removed on exit.
                        raise RuntimeError("Packaged server exited during isolated startup") from None
                    time.sleep(.1)
            raise TimeoutError("Packaged server did not start")

        def wait(path):
            deadline = time.monotonic()+75
            while time.monotonic() < deadline:
                value = get(path)
                if value.get("finished_at"):
                    return value
                time.sleep(.15)
            raise TimeoutError("Packaged analysis did not finish: "+path)

        def no_key(value):
            return FIXTURE_KEY not in json.dumps(value, ensure_ascii=False)

        try:
            start()
            check("isolated_version", boot["version"] == EXPECTED_VERSION)
            check("no_inherited_credentials", not boot["settings"]["has_key"] and not boot["settings"]["configured"])
            configured = post("/api/settings", {"base_url": "https://api.siliconflow.cn/v1", "model": QWEN,
                "api_key": FIXTURE_KEY, "routing_mode": "dispatcher", "model_pool": [QWEN, GLM],
                "role_models": {"process": QWEN, "critic": GLM}})
            check("role_routes_saved", configured["routing_mode"] == "dispatcher"
                and configured["role_models"] == {"process": QWEN, "critic": GLM}
                and configured["model_pool"] == [QWEN, GLM] and configured["has_key"])
            check("settings_response_redacts_key", "api_key" not in configured and no_key(configured))
            stored_settings = json.loads((data_dir / "settings.json").read_text())
            check("private_settings_persist_routes", stored_settings["role_models"] == configured["role_models"]
                and stored_settings["api_key"] == FIXTURE_KEY)
            check("private_settings_file_permissions", (data_dir / "settings.json").stat().st_mode & 0o077 == 0)

            batches = []
            for start_index, end_index in ((0, 230), (230, 500)):
                original_part = "\n".join(captured_events[start_index:end_index])
                ident = post("/api/analyses", {"filename": "public-sysmon-%03d-%03d.xml" % (start_index+1, end_index),
                    "format": "windows_xml", "text": original_part})["id"]
                source = wait("/api/analyses/"+ident)
                adapter = source["provenance"]["import_adapter"]
                check("public_split_%d_%d_unchanged" % (start_index+1, end_index),
                    source["status"] == "completed" and source["audit"]["valid"]
                    and len(source["records"]) == end_index-start_index
                    and adapter["original_text"] == original_part
                    and [row["sha256"] for row in adapter["line_map"]]
                    == [hashlib.sha256(event.encode()).hexdigest() for event in captured_events[start_index:end_index]])
                batches.append(source)

            primary, context = batches
            options = {"adaptive": True, "context_scope": "same_host", "context_window_seconds": 300,
                       "context_analysis_ids": [context["id"]]}
            preview = post("/api/analyses/"+primary["id"]+"/windows-preview", options)
            check("cross_batch_preview_eligible", preview["eligible"])
            target = next(case for case in preview["incidents"]["incidents"] if "L000196" in case["record_ids"])
            options["incident_id"] = target["id"]
            preview = post("/api/analyses/"+primary["id"]+"/windows-preview", options)
            check("actual_child_incident_selected", preview["eligible"] and "L000196" in preview["selected_incident"]["record_ids"])
            rid = post("/api/runs", {"orchestration": "windows_multi_agent_v1", "analysis_id": primary["id"],
                **options, "hayabusa_mode": "skip", "mode": "demo", "max_parallel": 3})["id"]
            run = wait("/api/runs/"+rid)
            case = run["windows_case"]
            investigation = run["collaboration"]["investigation"]
            coverage = investigation["coverage"]
            check("frozen_multi_source_schema", case["schema_version"] == 2 and investigation["schema_version"] == 2)
            check("actual_cross_batch_disclosure", run["status"] == "completed" and coverage["cross_batch_records"] > 0)
            check("actual_cross_incident_disclosure", coverage["cross_incident_records"] > 0)
            parent_issues = [q for q in investigation["issues"] if q["kind"] == "parent_process" and q["status"] == "resolved"]
            check("two_questions_with_parent_resolved", len(investigation["issues"]) >= 2 and bool(parent_issues))
            origins = case["context"]["evidence_origins"]
            direct_parent_ids = {m["evidence_id"] for q in parent_issues for m in q["relationship_witness"]["matches"]}
            check("actual_parent_source_is_second_batch_record_six", any(origins[e]["analysis_id"] == context["id"]
                and origins[e]["record_id"] == "L000006" for e in direct_parent_ids))
            check("supplement_tasks_completed", any(t.get("issue_id") and t["status"] == "completed"
                for t in run["collaboration"]["tasks"]))
            check("zero_model_calls", run["metrics"]["model_calls"] == 0
                and not any(e["kind"] in ("model_call", "model_response") for e in run["events"]))
            check("hayabusa_skipped", not run.get("preparation", {}).get("hayabusa_job_id"))
            check("run_audit_valid", run["audit"]["valid"])
            exported = get("/api/runs/"+rid+"/export")
            check("export_verifies_offline", post("/api/verify", {"bundle": exported})["valid"])
            public_state = {"bootstrap": get("/api/bootstrap"), "collaboration": get("/api/collaboration"),
                            "run": run, "export": exported, "preview": preview}
            check("public_state_and_export_redact_key", no_key(public_state))
            with opener.open(base+"/static/collaboration-graph.js", timeout=5) as response:
                graph = response.read().decode()
                check("context_ui_packaged", "graph-investigation" in graph and "cross_batch_records" in graph)

            # A fresh incident-only seed must not see the already-imported
            # future context until a committed HTTP arrival triggers its watch.
            seed_id = post("/api/runs", {"orchestration": "windows_multi_agent_v1",
                "analysis_id": primary["id"], "adaptive": True, "incident_id": target["id"],
                "context_scope": "incident", "hayabusa_mode": "skip", "mode": "demo"})["id"]
            seed = wait("/api/runs/"+seed_id)
            check("live_seed_sealed", seed["status"] == "completed" and seed["audit"]["valid"])
            created = post("/api/sources", {"kind": "http", "format": "windows_event", "name": "Package live source"})
            source_id, bearer = created["source"]["id"], created["ingest_token"]
            watched = post("/api/live-cases", {"run_id": seed_id, "source_ids": [source_id], "max_auto_runs": 3})["watch"]
            def push(batch_id):
                event = json.loads(context["records"][5]["raw"])
                request = urllib.request.Request(base+"/api/sources/"+source_id+"/ingest",
                    json.dumps({"batch_id": batch_id, "events": [event]}).encode(),
                    {"Content-Type": "application/json", "Authorization": "Bearer "+bearer}, method="POST")
                with opener.open(request, timeout=45) as response:
                    return json.load(response)
            receipt = push("late-parent")
            retry = push("late-parent")
            renamed = push("late-parent-again")
            check("collector_retries_do_not_reparse", retry["duplicate"] and retry["analysis_id"] == receipt["analysis_id"] and renamed["analysis_id"] is None)
            end = time.monotonic()+30
            while time.monotonic() < end:
                live = next(w for w in get("/api/live-cases")["watches"] if w["id"] == watched["id"])
                if live["latest_run_id"] != seed_id and live["status"] == "active":
                    break
                if live["status"] == "attention":
                    raise RuntimeError(live["last_error"])
                time.sleep(.15)
            check("http_commit_automatically_dispatches_delta", live["latest_run_id"] != seed_id and live["stats"]["auto_runs"] == 1)
            update = get("/api/runs/"+live["latest_run_id"])
            check("delta_sealed_with_one_new_record", update["status"] == "completed" and update["audit"]["valid"] and len(update["collaboration"]["investigation"]["live_delta"]["new_evidence_ids"]) == 1)
            check("delta_parent_review_resolved", any(q["kind"] == "parent_process" and q["status"] == "resolved" for q in update["collaboration"]["investigation"]["issues"]))
            check("delta_no_model_or_planner_call", update["metrics"]["model_calls"] == 0 and update["collaboration"]["plan"]["source"] == "host_live_delta")
            check("delta_offline_export_valid", post("/api/verify", {"bundle": get("/api/runs/"+update["id"]+"/export")})["valid"])
            check("watch_excludes_credentials", bearer not in json.dumps(live) and no_key(live))

            # Confirm the new proof package remains loadable after persistence,
            # and that saved role routes survive a genuinely new process.
            stop()
            start()
            check("role_routes_survive_restart", boot["settings"]["role_models"] == configured["role_models"]
                and boot["settings"]["routing_mode"] == "dispatcher" and boot["settings"]["has_key"] and no_key(boot))
            restored = get("/api/runs/"+rid)
            check("sealed_context_survives_restart", restored["audit"]["valid"]
                and restored["windows_case"]["case_digest"] == case["case_digest"]
                and restored["collaboration"]["investigation"]["coverage"] == coverage)
            restored_live = next(w for w in get("/api/live-cases")["watches"] if w["id"] == watched["id"])
            check("watch_survives_restart_without_redispatch", restored_live["stats"]["auto_runs"] == 1 and restored_live["latest_run_id"] == update["id"] and restored_live["active_run_id"] is None)
            check("delta_survives_restart", get("/api/runs/"+update["id"])["audit"]["valid"])
            check("no_outbound_attempts", not network_log.exists() or not network_log.read_text().strip())
            summary = {"status": run["status"], "model_calls": run["metrics"]["model_calls"],
                "imported_records": [len(batch["records"]) for batch in batches],
                "cross_batch_records": coverage["cross_batch_records"],
                "cross_incident_records": coverage["cross_incident_records"],
                "new_records": coverage["new_records"],
                "questions": [{"kind": q["kind"], "status": q["status"]} for q in investigation["issues"]]}
        finally:
            stop()

    report = {"passed": True, "checks": checks, "result": summary,
        "package_sha256": hashlib.sha256(APP.read_bytes()).hexdigest(),
        "capture_sha256": hashlib.sha256(raw).hexdigest(),
        "scope": "Isolated packaged application; 500 unchanged public capture events split into 230/270 records; deterministic offline execution, zero model calls, outbound connections blocked. This is functional acceptance, not a detection-accuracy benchmark."}
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2))
    print(json.dumps(report, ensure_ascii=False))


if __name__ == "__main__":
    main()
