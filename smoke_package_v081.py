"""Exercise the released zipapp from an isolated directory; never calls a model."""
import copy
import hashlib
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "output/协证卫士_v0.8.1.pyz"


def main():
    checks = []
    def check(name, condition):
        if not condition:
            raise AssertionError(name)
        checks.append(name)
    with zipfile.ZipFile(APP) as z:
        check("licenses_and_notice_packaged", all(p in z.namelist() for p in (
            "agentguard/third_party/hayabusa/LICENSE.txt", "agentguard/third_party/hayabusa/RULES-LICENSE.txt", "agentguard/third_party/agentdojo/LICENSE", "agentguard/third_party/camel/LICENSE", "agentguard/third_party/camel/NOTICE",
            "agentguard/third_party/sigma/LICENSE.Detection.Rules.md", "agentguard/third_party/sigma_windows/LICENSE.Detection.Rules.md", "agentguard/collectors/windows.ps1", "agentguard/third_party/drain3/LICENSE-Drain3-MIT.txt")))
        archived = next(n for n in z.namelist() if n.startswith("agentguard/evaluation_runs/") and n.endswith(".json"))
        archive_id = json.loads(z.read(archived))["id"]
    with tempfile.TemporaryDirectory(prefix="agentguard-v081-package-") as folder:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        base = f"http://127.0.0.1:{port}"
        process = None
        token = ""
        def start():
            nonlocal process, token
            process = subprocess.Popen([sys.executable, str(APP), "--port", str(port), "--data-dir", str(Path(folder) / "data"), "--no-browser"], cwd=folder, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            for _ in range(100):
                try:
                    boot = get("/api/bootstrap")
                    token = boot["csrf_token"]
                    return boot
                except (OSError, urllib.error.URLError):
                    if process.poll() is not None:
                        raise RuntimeError("打包服务未启动")
                    time.sleep(.05)
            raise TimeoutError("打包服务启动超时")
        def get(path):
            with urllib.request.urlopen(base + path, timeout=5) as response:
                return json.loads(response.read())
        def post(path, data):
            req = urllib.request.Request(base + path, json.dumps(data).encode(), {"Content-Type": "application/json", "X-CSRF-Token": token}, method="POST")
            with urllib.request.urlopen(req, timeout=10) as response:
                return json.loads(response.read())
        def push(path, data, bearer):
            req = urllib.request.Request(base + path, json.dumps(data).encode(), {"Content-Type": "application/json", "Authorization": "Bearer " + bearer}, method="POST")
            with urllib.request.urlopen(req, timeout=10) as response:
                return json.loads(response.read())
        def wait(path):
            for _ in range(100):
                record = get(path)
                if record.get("finished_at"):
                    return record
                time.sleep(.03)
            raise TimeoutError(path)
        try:
            check("isolated_boot_v081", start()["version"] == "0.8.1")
            for asset, marker, mime in (
                ("collaboration-model.js", "AgentCollaborationModel", "text/javascript"),
                ("collaboration-graph.js", "AgentCollaborationGraph", "text/javascript"),
                ("collaboration-graph.css", "graph", "text/css"),
            ):
                with urllib.request.urlopen(base + "/static/" + asset, timeout=5) as response:
                    check("graph_asset_" + asset, response.status == 200 and marker in response.read().decode() and mime in response.headers["Content-Type"])
                    check("graph_asset_no_store_" + asset, response.headers["Cache-Control"] == "no-store")
            with urllib.request.urlopen(base + "/", timeout=5) as response:
                html = response.read().decode()
                check("graph_before_workflow_details", html.index('id="collaboration-graph"') < html.index('id="workflow-dashboard"'))
                check("graph_modules_before_app", html.index('/static/collaboration-model.js') < html.index('/static/app.js') and html.index('/static/collaboration-graph.js') < html.index('/static/app.js'))
            collaboration = get("/api/collaboration")
            check("multi_agent_limits_available", collaboration["limits"]["max_parallel"] == 3 and collaboration["limits"]["max_tasks"] == 4)
            check("unconfigured_paid_workflow_disabled", not collaboration["api_available"])
            mid = post("/api/runs", {"scenario": "baseline", "mode": "demo", "policy": "full", "orchestration": "multi_agent_v1", "max_parallel": 2})["id"]
            multi = wait("/api/runs/" + mid)
            check("multi_agent_tasks_executed", multi["status"] == "completed" and multi["collaboration"]["metrics"]["tasks_completed"] == 2)
            check("offline_mode_not_claimed_as_model_planning", multi["collaboration"]["plan"]["source"] == "deterministic" and multi["metrics"]["model_calls"] == 0)
            check("cross_review_and_messages_present", multi["collaboration"]["review"]["final_status"] == "host_verified" and len(multi["collaboration"]["messages"]) >= 4)
            check("new_schema3_audit_valid", multi["events"][0]["data"]["schema_version"] == 3 and multi["audit"]["valid"])
            changed = copy.deepcopy(multi)
            changed["collaboration"]["tasks"][0]["goal"] = "forged"
            check("task_mutation_rejected", not post("/api/verify", {"bundle": changed})["valid"])
            check("optional_dependencies_missing_explicitly", not get("/api/integrations")["hayabusa"]["available"] and not get("/api/integrations")["agentdojo"]["available"])
            check("five_components_available", len(get("/api/components")["components"]) == 5)
            with urllib.request.urlopen(base + "/") as response:
                page = response.read().decode()
            with urllib.request.urlopen(base + "/static/interface.js") as response:
                check("visual_helpers_bundled", response.status == 200 and b"updatePreview" in response.read())
            check("new_pages_bundled", "日志研判" in page and "组件与来源" in page and "智能体安全测试" in page)
            text = "\n".join(f"2026-10-21T09:00:{i:02d}Z host sshd: Failed password for root from 192.0.2.8 port 22" for i in range(5))
            text += "\n2026-10-21T09:00:06Z host sshd: Accepted publickey for root from 192.0.2.8 port 22"
            text += "\n2026-10-21T09:00:07Z host crontab[12]: (root) REPLACE (root)"
            bid = post("/api/analyses", {"filename": "package-synthetic.log", "text": text})["id"]
            batch = wait("/api/analyses/" + bid)
            check("batch_completed_and_sealed", batch["status"] == "completed" and batch["audit"]["valid"])
            check("drain_templates_cover_every_line", sum(t["count"] for t in batch["templates"]) == 7)
            check("real_program_name_sigma_mapping", len(batch["detections"]) == 1 and batch["records"][-1]["service"] == "cron")
            check("two_time_correlations", {c["rule_id"] for c in batch["correlations"]} == {"ag_failed_burst", "ag_success_after_failures"})
            check("capability_metadata_bound", all(f["capabilities"]["readers"] == ["critic", "log", "reporter"] for f in batch["detections"] + batch["correlations"]))
            exported = get("/api/analyses/" + bid + "/export")
            check("offline_verify_api", post("/api/verify", {"bundle": exported})["valid"])
            altered = copy.deepcopy(exported)
            altered["records"][0]["fields"]["user"] = "forged"
            check("tampered_record_rejected", not post("/api/verify", {"bundle": altered})["valid"])
            transferred = post("/api/analyses/" + bid + "/handoff", {"evidence_ids": [f"L{i:06d}" for i in range(1, 7)]})
            rid = post("/api/runs", {"scenario": "clean", "mode": "demo", "policy": "full", "custom_data": transferred["custom_data"]})["id"]
            run = wait("/api/runs/" + rid)
            check("handoff_to_original_workbench", {f["rule"] for f in run["findings"]} == {"brute_force", "root_login"})
            check("zero_paid_model_calls", run["metrics"]["model_calls"] == 0)
            check("original_run_audit", run["audit"]["valid"])
            check("archived_v02_audit_compatible", get("/api/runs/" + archive_id)["audit"]["valid"])
            configured = post("/api/sources", {"kind": "http", "name": "Isolated packaged Windows source", "format": "windows_event"})
            source_id, source_token = configured["source"]["id"], configured["ingest_token"]
            path = "/api/sources/" + source_id + "/ingest"
            event = {"EventID": 1, "Provider_Name": "Microsoft-Windows-Sysmon", "Channel": "Microsoft-Windows-Sysmon/Operational", "Computer": "test-windows", "TimeCreated": "2026-10-21T09:00:00.1234567Z", "EventRecordID": 1, "EventData": {"ProcessGuid": "{test-a}", "Image": "C:\\Windows\\net.exe", "CommandLine": "net user example /add"}}
            payload = {"batch_id": "package-windows-1", "events": [event]}
            ack = push(path, payload, source_token)
            detail = get("/api/sources/" + source_id)
            check("native_windows_source_ingested", ack["accepted"] and detail["stats"]["parsed_records"] == 1)
            check("windows_sigma_extension_applied", detail["alerts"][0]["rule_id"] == "cd219ff3-fa99-45d4-8380-a7d15116c6dc")
            check("source_token_not_in_public_payload", source_token not in json.dumps(detail) and "token_hash" not in detail)
            check("source_batch_retry_idempotent", push(path, payload, source_token)["duplicate"])
            native = get("/api/analyses/" + ack["analysis_id"] + "/export")
            check("native_guid_graph_in_sealed_artifact", native["audit"]["valid"] and len(native["entities"]["processes"]) == 1 and native["entities"]["processes"][0]["creation_observed"])
            with urllib.request.urlopen(base + "/api/collectors/windows.ps1") as response:
                script = response.read().decode("utf-8")
            check("windows_collector_download_available", "Get-WinEvent" in script and "Send-Pending" in script and "MaxRetainedBytes" in script)
            post("/api/sources/" + source_id + "/alerts/" + detail["alerts"][0]["id"] + "/review", {"disposition": "reviewed", "note": "Synthetic package QA"})
            check("manual_review_persisted", get("/api/sources/" + source_id)["alerts"][0]["disposition"] == "reviewed")
            windows = {"product": "windows", "service": "security", "host": "win", "fields": {"EventID": "4720"}, "message": "New account\r\nSubject"}
            jid = post("/api/analyses", {"format": "jsonl", "text": json.dumps(windows)})["id"]
            win = wait("/api/analyses/" + jid)
            check("jsonl_multiline_description", win["status"] == "completed" and len(win["detections"]) == 1)
            windows_batch_id = post("/api/analyses", {"format": "windows_event", "filename": "package-windows.jsonl", "text": json.dumps(event)})["id"]
            windows_batch = wait("/api/analyses/" + windows_batch_id)
            preview = post("/api/analyses/" + windows_batch_id + "/windows-preview", {})
            check("windows_preview_read_only_and_bounded", preview["eligible"] and preview["selection"]["selected_records"] == 1)
            wid = post("/api/runs", {"orchestration": "windows_multi_agent_v1", "analysis_id": windows_batch_id, "hayabusa_mode": "skip", "mode": "demo"})["id"]
            windows_run = wait("/api/runs/" + wid)
            check("windows_schema4_pipeline_complete", windows_run["status"] == "completed" and windows_run["audit"]["valid"] and windows_run["events"][0]["data"]["schema_version"] == 4)
            check("windows_process_and_critic_executed", any(t["role"] == "process" for t in windows_run["collaboration"]["tasks"]) and windows_run["collaboration"]["review"]["final_status"] == "host_verified")
            check("windows_original_and_model_view_both_bound", "raw" in windows_run["evidence"][0]["content"] and "raw" not in windows_run["windows_case"]["model_views"][0]["content"])
            check("windows_export_verifies", post("/api/verify", {"bundle": get("/api/runs/" + wid + "/export")})["valid"])
            forged = copy.deepcopy(windows_run)
            forged["windows_case"]["role_catalog"]["network"]["evidence_ids"].append("E001")
            check("windows_scope_tamper_rejected", not post("/api/verify", {"bundle": forged})["valid"])
            check("windows_no_fabricated_api_calls", windows_run["metrics"]["model_calls"] == 0)
            audit_path = Path(folder) / "batch.json"
            audit_path.write_text(json.dumps(exported))
            cli = subprocess.run([sys.executable, str(APP), "--verify", str(audit_path)], cwd=folder, capture_output=True, timeout=10)
            check("isolated_cli_verify", cli.returncode == 0 and json.loads(cli.stdout)["valid"])
            process.terminate()
            process.wait(timeout=5)
            start()
            check("restart_restores_batch", get("/api/analyses/" + bid)["audit"]["valid"])
            check("restart_restores_model_run", get("/api/runs/" + rid)["audit"]["valid"])
            check("restart_restores_multi_agent_schema3", get("/api/runs/" + mid)["audit"]["valid"])
            check("restart_restores_windows_schema4", get("/api/runs/" + wid)["audit"]["valid"])
            check("restart_restores_source_receipt", push(path, payload, source_token)["duplicate"])
            check("restart_restores_source_review", get("/api/sources/" + source_id)["alerts"][0]["disposition"] == "reviewed")
        finally:
            if process is not None and process.poll() is None:
                process.terminate()
                process.wait(timeout=5)
    record = {"app_version": "0.8.1", "python": sys.version.split()[0], "passed": len(checks), "checks": checks,
              "sha256": hashlib.sha256(APP.read_bytes()).hexdigest(), "scope": "Isolated zipapp, temporary data directory, local synthetic data, zero model API calls"}
    (ROOT / "output/v0.8.1/packaged-smoke.json").write_text(json.dumps(record, ensure_ascii=False, indent=2))
    print(json.dumps(record, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
