"""Isolated zipapp acceptance for automatic incidents and adaptive evidence.

Uses public captured logs, offline rules, and a temporary empty data directory.
No configured credentials, external engine downloads or paid model requests.
"""
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "output/协证卫士_v0.10.0.pyz"


def main():
    checks = []
    def check(name, condition):
        if not condition:
            raise AssertionError(name)
        checks.append(name)
    with zipfile.ZipFile(APP) as archive:
        names = archive.namelist()
        check("adaptive_runtime_and_auditor_packaged", all("agentguard/"+name in names for name in (
            "windows_incidents.py", "windows_adaptive.py", "windows_investigation_audit.py")))
        check("personal_settings_excluded", not any(".data/" in n or n.endswith("settings.json") for n in names))
        check("licenses_preserved", "agentguard/third_party/hayabusa/LICENSE.txt" in names)
    with tempfile.TemporaryDirectory(prefix="agentguard-v0100-") as folder:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        base = "http://127.0.0.1:" + str(port)
        process = subprocess.Popen([sys.executable, str(APP), "--port", str(port), "--data-dir", folder,
                                    "--no-browser"], cwd=folder, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        def get(path):
            with urllib.request.urlopen(base+path, timeout=20) as response:
                return json.load(response)
        try:
            for _ in range(100):
                try:
                    boot = get("/api/bootstrap")
                    break
                except OSError:
                    if process.poll() is not None:
                        raise RuntimeError("Packaged server exited")
                    time.sleep(.05)
            else:
                raise TimeoutError("Packaged server did not start")
            check("isolated_version", boot["version"] == "0.10.0")
            def post(path, body):
                request = urllib.request.Request(base+path, json.dumps(body).encode(),
                    {"Content-Type": "application/json", "X-CSRF-Token": boot["csrf_token"]}, method="POST")
                with urllib.request.urlopen(request, timeout=30) as response:
                    return json.load(response)
            def wait(path):
                for _ in range(300):
                    value = get(path)
                    if value.get("finished_at"):
                        return value
                    time.sleep(.05)
                raise TimeoutError(path)
            raw = (ROOT/"evaluation/v05/raw/sysmon-account-create-4201-4700.xml").read_text()
            bid = post("/api/analyses", {"filename": "public-sysmon.xml", "format": "windows_xml", "text": raw})["id"]
            source = wait("/api/analyses/"+bid)
            check("public_500_records_imported", source["audit"]["valid"] and len(source["records"]) == 500)
            preview = post("/api/analyses/"+bid+"/windows-preview", {"adaptive": True})
            check("automatic_twenty_cases", preview["eligible"] and len(preview["incidents"]["incidents"]) == 20)
            rid = post("/api/runs", {"orchestration": "windows_multi_agent_v1", "analysis_id": bid,
                "adaptive": True, "incident_id": preview["selected_incident"]["id"],
                "hayabusa_mode": "skip", "mode": "demo", "max_parallel": 3})["id"]
            run = wait("/api/runs/"+rid)
            investigation = run["collaboration"]["investigation"]
            check("actual_local_enrichment", run["status"] == "completed" and investigation["coverage"]["new_records"] > 0)
            check("iterative_investigation_schema", investigation["schema_version"] == 2 and "followup_rounds" in investigation)
            check("supplement_tasks_created", any(t.get("issue_id") and t["status"] == "completed" for t in run["collaboration"]["tasks"]))
            check("zero_model_calls", run["metrics"]["model_calls"] == 0)
            check("question_review_and_audit", run["audit"]["valid"] and any(q["status"] == "resolved" for q in investigation["issues"]))
            exported = get("/api/runs/"+rid+"/export")
            check("export_verifies_offline", post("/api/verify", {"bundle": exported})["valid"])
            with urllib.request.urlopen(base+"/static/collaboration-graph.js", timeout=5) as response:
                check("adaptive_ui_packaged", "graph-investigation" in response.read().decode())
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
    report = {"passed": True, "checks": checks, "scope": "Isolated zipapp, real public captures, deterministic offline execution; zero model/API calls"}
    (ROOT/"output/v0.10.0/package-validation.json").write_text(json.dumps(report, ensure_ascii=False, indent=2))
    print(json.dumps(report, ensure_ascii=False))


if __name__ == "__main__":
    main()
