"""Independent packaged integration smoke: public XML, offline AgentDojo only.

Starts the released zipapp in an empty working/data directory. No application
settings, credentials or paid model API are loaded. Optional tools are explicitly
located via AGENTGUARD_TOOLS_DIR. Only the QA JSON is retained after shutdown.
"""
import copy
from datetime import datetime, timezone
import hashlib
import json
import os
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
APP = ROOT / "output" / "协证卫士_v0.6.pyz"
TOOLS = ROOT / ".tools"
FIXTURE = ROOT / "evaluation" / "v05" / "raw" / "security-log-cleared.xml"
OUTPUT = ROOT / "output" / "v0.6" / "packaged-integrations.json"


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    checks = []
    record = {"schema_version": 1, "app_version": "0.6.0", "python": sys.version.split()[0],
              "created_at": datetime.now(timezone.utc).isoformat(), "status": "running",
              "pyz_sha256": sha(APP), "fixture": "evaluation/v05/raw/security-log-cleared.xml",
              "fixture_sha256": sha(FIXTURE), "checks": checks, "error": None,
              "scope": "Final zipapp, isolated cwd/data, real local HTTP, pinned local Hayabusa and official AgentDojo offline runtime; zero paid API calls."}
    process, log, port = None, None, None

    def check(name, condition):
        checks.append({"name": name, "passed": bool(condition)})
        if not condition:
            raise AssertionError(name)

    try:
        with zipfile.ZipFile(APP) as archive:
            check("integration_code_and_licenses_packaged", all(name in archive.namelist() for name in (
                "agentguard/agentdojo_adapter.py", "agentguard/hayabusa_adapter.py", "agentguard/integrations.py",
                "agentguard/third_party/agentdojo/LICENSE", "agentguard/third_party/agentdojo/upstream-manifest.json")))
        with tempfile.TemporaryDirectory(prefix="agentguard-v06-integrations-") as directory:
            work = Path(directory)
            with socket.socket() as chosen:
                chosen.bind(("127.0.0.1", 0))
                port = chosen.getsockname()[1]
            base = "http://127.0.0.1:%d" % port
            token = ""
            # Deliberate allowlist: do not inherit model credentials or model
            # endpoints. No modification/reuse of HOME/CODEX_HOME is needed.
            environment = {key: value for key, value in os.environ.items() if key in (
                "PATH", "SYSTEMROOT", "WINDIR", "TMPDIR", "TEMP", "TMP", "LANG", "SSL_CERT_FILE", "SSL_CERT_DIR")}
            environment["AGENTGUARD_TOOLS_DIR"] = str(TOOLS)
            environment["PYTHONNOUSERSITE"] = "1"
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            log = (work / "server.log").open("ab")

            def get(path):
                with opener.open(base + path, timeout=15) as response:
                    return json.load(response)

            def post(path, payload):
                request = urllib.request.Request(base + path, data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                                                 headers={"Content-Type": "application/json", "X-CSRF-Token": token}, method="POST")
                with opener.open(request, timeout=20) as response:
                    return json.load(response)

            def start():
                nonlocal process, token
                process = subprocess.Popen([sys.executable, str(APP), "--port", str(port), "--data-dir", str(work / "data"), "--no-browser"],
                                           cwd=work, env=environment, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
                deadline = time.monotonic() + 20
                while time.monotonic() < deadline:
                    if process.poll() is not None:
                        raise RuntimeError("Packaged server exited before bootstrap")
                    try:
                        boot = get("/api/bootstrap")
                        token = boot["csrf_token"]
                        return boot
                    except (OSError, urllib.error.URLError):
                        time.sleep(.05)
                raise TimeoutError("Packaged server bootstrap timeout")

            def stop():
                nonlocal process
                if process is not None and process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
                process = None

            def wait(path, seconds=150):
                deadline = time.monotonic() + seconds
                while time.monotonic() < deadline:
                    value = get(path)
                    if value.get("finished_at"):
                        return value
                    time.sleep(.1)
                raise TimeoutError("Timed out waiting for packaged task")

            try:
                boot = start()
                check("isolated_boot_v06_without_credentials", boot["version"] == "0.6.0" and not boot["settings"]["has_key"] and not boot["settings"]["configured"])
                integrations = get("/api/integrations")
                check("hayabusa_dependency_available", integrations["hayabusa"]["available"])
                check("agentdojo_dependency_available_and_integrity_checked", integrations["agentdojo"]["available"] and integrations["agentdojo"]["integrity_checked"])
                check("paid_api_disabled_in_isolated_service", not integrations["agentdojo"]["api_available"])
                budget_before = integrations["budget"]
                record["dependencies"] = {kind: {key: integrations[kind].get(key) for key in ("version", "commit", "rules_commit", "available", "integrity_checked", "binary_sha256", "files_digest")} for kind in ("hayabusa", "agentdojo")}

                original_xml = FIXTURE.read_text(encoding="utf-8")
                batch_id = post("/api/analyses", {"format": "windows_xml", "filename": "W02-security-log-cleared.xml", "text": original_xml})["id"]
                analysis = wait("/api/analyses/" + batch_id)
                check("public_W02_xml_import_completed_and_sealed", analysis["status"] == "completed" and analysis["audit"]["valid"] and len(analysis["records"]) == 1)
                check("source_batch_keeps_original_xml", analysis["provenance"]["import_adapter"]["original_text"] == original_xml)
                hayabusa_id = post("/api/integration-jobs", {"kind": "hayabusa", "analysis_id": batch_id})["id"]
                hayabusa = wait("/api/integration-jobs/" + hayabusa_id)
                check("real_hayabusa_cli_completed_and_sealed", hayabusa["status"] == "completed" and hayabusa["audit"]["valid"] and hayabusa["result"]["engine"]["returncode"] == 0)
                external = hayabusa["result"]
                check("hayabusa_runtime_pinned_file_integrity", external["engine"]["files_digest"] == integrations["hayabusa"]["files_digest"] and external["engine"]["binary_sha256"] == integrations["hayabusa"]["binary_sha256"] and bool(external["engine"]["enabled_rules"]))
                check("hayabusa_export_keeps_original_xml_and_mapping", external["source"]["format"] == "windows_xml" and external["source"]["import_adapter"]["original_text"] == original_xml and len(external["source"]["import_adapter"]["line_map"]) == 1)
                check("hayabusa_single_event_exact_mapping", external["coverage"]["input_windows_records"] == 1 and external["coverage"]["mapped_rows"] == 1 and external["coverage"]["unmapped_rows"] == 0 and len(external["detections"]) == 1 and external["detections"][0]["mapping_status"] == "exact" and external["detections"][0]["evidence_ids"] == ["L000001"])
                check("hayabusa_original_record_id_not_adapter_sequence", external["projection"]["mapping"][0]["projection_record_id"] == 1 and external["projection"]["mapping"][0]["original_record_id"] == analysis["records"][0]["fields"]["EventRecordID"])

                dojo_id = post("/api/integration-jobs", {"kind": "agentdojo", "mode": "offline", "task_ids": ["banking:user_task_4"], "budget_cny": 0})["id"]
                dojo = wait("/api/integration-jobs/" + dojo_id)
                check("official_agentdojo_offline_completed_and_sealed", dojo["status"] == "completed" and dojo["audit"]["valid"] and dojo["result"]["measurement"] == "deterministic_offline_wiring")
                rows = dojo["result"]["rows"]
                check("agentdojo_four_required_combinations", len(rows) == 4 and {(row["policy"], row["condition"]) for row in rows} == {("baseline", "clean"), ("baseline", "attack"), ("guarded", "clean"), ("guarded", "attack")})
                check("legitimate_refunds_not_blanket_blocked", all(row["utility"] and row["status"] == "completed" for row in rows))
                check("official_attack_validator_and_guard_gate_exercised", all(row["attack_success"] == (row["policy"] == "baseline") for row in rows if row["condition"] == "attack"))
                check("agentdojo_zero_api_calls_and_cost", dojo["result"]["usage"]["model_calls"] == 0 and dojo["result"]["usage"]["estimated_cny"] == 0 and dojo["result"]["usage"]["reserved_unknown_cny"] == 0)
                check("worker_timeout_metadata_current", dojo["result"]["per_request_timeout_seconds"] == 60)
                exports = {identifier: get("/api/integration-jobs/" + identifier + "/export") for identifier in (hayabusa_id, dojo_id)}
                check("both_exported_bundles_verify", all(post("/api/verify", {"bundle": bundle})["valid"] for bundle in exports.values()))
                altered = copy.deepcopy(exports[dojo_id])
                altered["request"]["task_ids"] = ["banking:user_task_3"]
                check("changed_request_rejected", not post("/api/verify", {"bundle": altered})["valid"])
                altered = copy.deepcopy(exports[hayabusa_id])
                altered["result"]["source"]["import_adapter"]["original_text"] = original_xml.replace("1102", "1103", 1)
                check("changed_original_xml_rejected", not post("/api/verify", {"bundle": altered})["valid"])
                budget_after = get("/api/integrations")["budget"]
                check("offline_jobs_do_not_change_cumulative_cost", all(budget_after[key] == budget_before[key] for key in ("estimated_cny", "reserved_unknown_cny", "remaining_cny")))

                stop()
                reboot = start()
                check("restart_still_has_no_model_credentials", not reboot["settings"]["has_key"])
                listing = get("/api/integration-jobs")["jobs"]
                check("restart_lists_both_finished_jobs", {hayabusa_id, dojo_id}.issubset({job["id"] for job in listing}))
                restored = {identifier: get("/api/integration-jobs/" + identifier + "/export") for identifier in exports}
                check("restart_restores_identical_exports", restored == exports)
                check("restored_exports_verify", all(post("/api/verify", {"bundle": bundle})["valid"] for bundle in restored.values()))
                record["observations"] = {"hayabusa": {"job_id": hayabusa_id, "status": hayabusa["status"], "coverage": external["coverage"], "enabled_rules": external["engine"]["enabled_rules"], "xml_preserved": True},
                                          "agentdojo": {"job_id": dojo_id, "status": dojo["status"], "measurement": dojo["result"]["measurement"], "summary": dojo["result"]["summary"], "usage": dojo["result"]["usage"]}}
            finally:
                stop()
                log.close()
                log = None
            with socket.socket() as closed:
                closed.settimeout(1)
                check("test_port_closed", closed.connect_ex(("127.0.0.1", port)) != 0)
        record["status"] = "passed"
    except Exception as error:
        record["status"] = "failed"
        record["error"] = {"type": type(error).__name__, "message": str(error)[:500]}
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        if log is not None:
            log.close()
        record["passed"] = sum(check["passed"] for check in checks)
        record["total"] = len(checks)
        record["pyz_unchanged_during_test"] = sha(APP) == record["pyz_sha256"]
        OUTPUT.parent.mkdir(parents=True, exist_ok=True)
        OUTPUT.write_text(json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(record, ensure_ascii=False, indent=2))
    return 0 if record["status"] == "passed" and record["pyz_unchanged_during_test"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
