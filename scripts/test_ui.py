"""Run offline Node/UI tests on an isolated loopback server and disposable files."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def replay(app, work, env):
    """Prepare isolated local, paid-API-free inputs for the four live read-only pages."""
    def wait(name, lookup, timeout=180):
        until = time.monotonic()+timeout
        while time.monotonic() < until:
            sessions = lookup()["sessions"]
            for row in sessions:
                if row["status"] == "attention":
                    raise RuntimeError(name + ": " + str(row.get("last_error")))
            if sessions and all(s["status"] == "completed" for s in sessions):
                return sessions
            time.sleep(.4)
        raise RuntimeError(name + " replay timed out")

    app.paired_replays.create({"dataset_id":"botsv1-wscript-tcp", "batch_interval_seconds":1,
                               "max_auto_runs":3, "mode":"demo"})
    wait("Paired", app.paired_replays.list)
    for dataset in ("otrf-scheduled-task", "otrf-registry-run-key"):
        app.public_streams.create({"dataset_id":dataset, "mode":"demo", "interval_seconds":1,
                                   "max_auto_runs":6, "fault_profile":"resilience", "hayabusa_mode":"skip"})
    sessions = wait("Windows", app.public_streams.list)
    latest = max(sessions, key=lambda s: app.get_run(s["latest_run_id"])["created_at"])
    if any(s["stats"]["model_calls"] for s in sessions):
        raise RuntimeError("Unexpected model usage in offline tests")
    env.update(AGENTGUARD_PUBLIC_SESSION=latest["id"], AGENTGUARD_WATCH_ID=latest["watch_id"],
               AGENTGUARD_PUBLIC_UI_OUTPUT=str(work / "public"), AGENTGUARD_LIVE_UI_OUTPUT=str(work / "live"),
               AGENTGUARD_UI_OUTPUT=str(work / "screens"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--only", nargs="+", help="Test stems, e.g. test_alert_workbench_ui")
    parser.add_argument("--replay", action="store_true",
                        help="Also prepare original public recordings for four live read-only UI tests")
    args = parser.parse_args()
    files = [p for p in sorted((ROOT / "tests").glob("test_*.cjs"))
             if not p.name.endswith("_actual_ui.cjs") or p.name == "test_windows_host_actual_ui.cjs" or args.replay]
    if args.only:
        missing = set(args.only) - {p.stem for p in files}
        if missing:
            parser.error("Unknown offline tests: " + ", ".join(sorted(missing)))
        files = [p for p in files if p.stem in args.only]
    for name in ("AGENTGUARD_API_KEY", "AGENTGUARD_BASE_URL", "AGENTGUARD_MODEL"):
        os.environ.pop(name, None)
    from agentguard.batch import AnalysisRunner
    from agentguard.server import create_server
    with tempfile.TemporaryDirectory(prefix="agentguard-ui-") as directory:
        work = Path(directory)
        server = create_server(work / "db", 0)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            event = {"EventID":1, "Provider_Name":"Microsoft-Windows-Sysmon",
                     "Channel":"Microsoft-Windows-Sysmon/Operational", "Computer":"LAB-WIN",
                     "TimeCreated":"2026-11-03T08:30:00Z", "EventRecordID":10,
                     "EventData":{"Image":"demo.exe","ProcessGuid":"{lab}"}}
            result = AnalysisRunner("a"*16, {"format":"windows_event", "filename":"test-windows.jsonl",
                                            "text":json.dumps(event)}).execute()
            if result["status"] != "completed" or not result["audit"]["valid"]:
                raise ValueError("The disposable Windows event batch failed to seal.")
            server.app.save_source_analysis(result)
            env = {**os.environ,
                   "AGENTGUARD_BASE_URL":"http://127.0.0.1:%d" % server.server_port,
                   "AGENTGUARD_ANALYSIS_ID":result["id"], "AGENTGUARD_PYTHON":sys.executable,
                   "AGENTGUARD_HOST_UI_OUTPUT":str(work / "host")}
            failed = []
            seeded = False
            files.sort(key=lambda p: p.name.endswith("_actual_ui.cjs") and p.name != "test_windows_host_actual_ui.cjs")
            for path in files:
                if path.name.endswith("_actual_ui.cjs") and path.name != "test_windows_host_actual_ui.cjs" and not seeded:
                    print("Replaying paired and Windows public samples in local mode", flush=True)
                    replay(server.app, work, env)
                    seeded = True
                print("Running", path.name, flush=True)
                try:
                    test = subprocess.run(["node", str(path)], cwd=ROOT, env=env, timeout=120)
                    if test.returncode:
                        failed.append(path.name)
                except subprocess.TimeoutExpired:
                    failed.append(path.name)
            print(json.dumps({"files": len(files), "passed": len(files)-len(failed), "failed": failed}))
            return int(bool(failed))
        finally:
            server.shutdown()
            server.server_close()
            worker.join(2)


if __name__ == "__main__":
    raise SystemExit(main())
