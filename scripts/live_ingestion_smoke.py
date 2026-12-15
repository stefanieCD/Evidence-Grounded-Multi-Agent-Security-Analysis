"""Opt-in real API acceptance over the normal committed HTTP collector path.

Events are an unchanged pinned public Sysmon capture, delivered in separate
arrivals. This exercises a live server; it does not claim a connected Windows OS.
The collector bearer is held only in process memory and never written to output.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from agentguard.windows_events import xml_events


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-paid-smoke", action="store_true")
    parser.add_argument("--base-url", default="http://127.0.0.1:8765")
    parser.add_argument("--resume-session", type=Path, help="Reuse an already sealed seed/first delta without repeating paid calls")
    args = parser.parse_args()
    if not args.run_paid_smoke:
        parser.error("Actual API acceptance requires --run-paid-smoke")
    base = args.base_url
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    token, source_token = None, None
    output = ROOT / "output/v0.12.0"
    output.mkdir(parents=True, exist_ok=True)
    checks, session = {}, {}
    watch_id = None

    def call(path, body=None, bearer=None):
        headers = {"Content-Type": "application/json"}
        if body is not None:
            headers["Authorization" if bearer else "X-CSRF-Token"] = "Bearer " + bearer if bearer else token
        request = urllib.request.Request(base + path, data=None if body is None else json.dumps(body).encode(), headers=headers)
        with opener.open(request, timeout=90) as response:
            return json.load(response)

    def save(name, data):
        encoded = json.dumps(data, ensure_ascii=False, indent=2)
        if source_token and source_token in encoded:
            raise AssertionError("Collector token must not be exported")
        (output / (name + ".json")).write_text(encoded, encoding="utf-8")

    def wait_run(rid, seconds=260):
        end, last = time.monotonic() + seconds, None
        while time.monotonic() < end:
            try:
                run = call("/api/runs/" + rid)
            except urllib.error.HTTPError as error:
                if error.code != 404:
                    raise
                time.sleep(.3)
                continue
            state = {"id": rid, "status": run["status"], "events": len(run.get("events", [])), "calls": run.get("metrics", {}).get("model_calls", 0)}
            if state != last:
                print(json.dumps(state), flush=True)
                last = state
            if run.get("finished_at"):
                save("live-run-" + rid, run)
                return run
            time.sleep(.8)
        raise TimeoutError("Live run did not finish within the acceptance deadline")

    def watch():
        return next(row for row in call("/api/live-cases")["watches"] if row["id"] == watch_id)

    def wait_update(previous_run, seconds=260):
        end, last = time.monotonic() + seconds, None
        while time.monotonic() < end:
            row = watch()
            state = {k: row.get(k) for k in ("id", "status", "latest_run_id", "active_run_id", "pending_analysis_ids", "stats")}
            if state != last:
                print(json.dumps(state, ensure_ascii=False), flush=True)
                last = state
            rid = row.get("active_run_id") or row.get("latest_run_id")
            if rid and rid != previous_run:
                run = wait_run(rid, max(1, end-time.monotonic()))
                # Let the scheduler record the terminal outcome before asserting.
                for _ in range(30):
                    latest = watch()
                    if latest.get("latest_run_id") == rid and latest.get("status") != "processing":
                        return run, latest
                    time.sleep(.3)
                return run, watch()
            if row.get("status") in ("attention", "exhausted"):
                save("live-watch-failed", row)
                raise RuntimeError("Live watcher requires attention before an update run")
            time.sleep(.8)
        raise TimeoutError("Committed arrival did not start an incremental review")

    try:
        boot = call("/api/bootstrap")
        token = boot["csrf_token"]
        before = call("/api/collaboration")
        if boot["version"] != "0.12.0" or not before["api_available"] or before["budget"]["remaining_cny"] < 3:
            raise RuntimeError("Expected metered v0.12.0 server with at least 3 CNY available")
        manifest = json.loads((ROOT / "evaluation/v05/source-manifest.json").read_text())
        raw = (ROOT / "evaluation/v05/raw/sysmon-account-create-4201-4700.xml").read_bytes()
        checks["pinned_capture_unchanged"] = hashlib.sha256(raw).hexdigest() == manifest["excerpt"]["sha256"]
        if not checks["pinned_capture_unchanged"]:
            raise RuntimeError("Capture source hash changed")
        text, _ = xml_events(raw.decode())
        lines = text.splitlines()
        events = [json.loads(row) for row in lines]
        if args.resume_session:
            session.update(json.loads(args.resume_session.read_text()))
            sid = session["source_id"]
            # Equivalent source-scoped token rotation, never exported.
            created = call("/api/sources/" + sid + "/rotate-token", {})
            source_token = created["ingest_token"]
        else:
            created = call("/api/sources", {"name": "公开 Sysmon 实际采集 · 分批到达验证", "kind": "http", "format": "windows_event"})
            sid, source_token = created["source"]["id"], created["ingest_token"]
        path = "/api/sources/" + sid + "/ingest"

        def ingest(name, indices):
            return call(path, {"batch_id": name, "events": [events[i-1] for i in indices]}, source_token)

        first = ingest("original-001-230", range(1, 231))
        analysis_id = first["analysis_id"]
        analysis = call("/api/analyses/" + analysis_id)
        checks["initial_http_capture_bytes"] = [r["raw"] for r in analysis["records"]] == lines[:230]
        preview = call("/api/analyses/" + analysis_id + "/windows-preview", {"adaptive": True, "context_scope": "incident"})
        selected = next(item for item in preview["incidents"]["incidents"] if "L000196" in item["record_ids"])
        request = {"orchestration": "windows_multi_agent_v1", "analysis_id": analysis_id, "adaptive": True,
                   "incident_id": selected["id"], "context_scope": "incident", "hayabusa_mode": "run", "mode": "api", "policy": "full",
                   "max_parallel": 3, "max_calls": 16, "budget_cny": 1, "deadline_seconds": 180,
                   "objective": "分析当前原始 Sysmon 案件。围绕 L000196 进程的直接父进程上下文缺口提出并复核具体问题；尚无原始父进程证据就保留未解决。后续新日志到达由系统增量补证。"}
        rid = session["seed_run_id"] if args.resume_session else call("/api/runs", request)["id"]
        core_hashes = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (ROOT/"agentguard").glob("*.py")}
        session.update(source_id=sid, seed_analysis_id=analysis_id, seed_run_id=rid, budget_before=session.get("budget_before", before["budget"]),
                       upstream_commit=manifest["commit"], source_capture=manifest["excerpt"], request=request,
                       scope="公开实验环境真实采集 Sysmon 日志经 HTTP 分批到达；真实 API 增量分析。未连接当前 Windows 主机。",
                       executed_core_sha256=session.get("executed_core_sha256", core_hashes))
        if args.resume_session:
            session["resume_core_sha256"] = core_hashes
        save("live-ingestion-session", session)
        seed = wait_run(rid)
        checks["seed_completed_and_auditable"] = seed["status"] == "completed" and seed["audit"]["valid"]
        if not checks["seed_completed_and_auditable"]:
            raise RuntimeError("Initial real model run did not complete")
        created_watch = call("/api/live-cases", {"run_id": rid, "source_ids": [sid], "max_auto_runs": 3})["watch"]
        watch_id = created_watch["id"]
        if created_watch["status"] == "paused":
            call("/api/live-cases/" + watch_id + "/resume", {})
        session["watch_id"] = watch_id
        save("live-ingestion-session", session)
        parent_receipt = ingest("late-original-236-parent", [236])
        # Same request and same event under another delivery ID must not parse
        # or invoke the model again, even while the first dispatch is pending.
        exact_retry = ingest("late-original-236-parent", [236])
        renamed_retry = ingest("late-original-236-parent-redelivery", [236])
        first_delta, state1 = wait_update(rid)
        save("live-watch-first-update", state1)
        checks["parent_update_completed"] = first_delta["status"] == "completed" and first_delta["audit"]["valid"]
        checks["transport_retry_idempotent"] = exact_retry.get("duplicate") is True and exact_retry.get("analysis_id") == parent_receipt.get("analysis_id")
        checks["new_delivery_identical_event_no_analysis"] = renamed_retry.get("analysis_id") in (None, parent_receipt.get("analysis_id"))
        session["first_delta_run_id"] = first_delta["id"]
        second_receipt = ingest("late-original-234-235-activity", [234, 235])
        second_delta, state2 = wait_update(first_delta["id"])
        session["second_delta_run_id"] = second_delta["id"]
        checks["second_update_completed"] = second_delta["status"] == "completed" and second_delta["audit"]["valid"]
        counts_before = state2.get("stats", {}).get("auto_runs")
        final_retry = ingest("late-original-234-235-redelivery", [234, 235])
        unrelated = ingest("unrelated-original-500", [500])
        # A small bounded grace period covers two complete scheduler polls.
        time.sleep(5)
        final_watch = watch()
        checks["repeated_and_unrelated_no_new_model_run"] = final_watch.get("stats", {}).get("auto_runs") == counts_before
        all_delta_calls = [event for run in (first_delta, second_delta) for event in run.get("events", []) if event["kind"] == "model_call"]
        checks["delta_calls_are_real"] = bool(all_delta_calls) and all(run.get("metrics", {}).get("model_responses", 0) > 0 for run in (first_delta, second_delta))
        checks["no_repeat_planner_calls"] = not any(event.get("actor") == "planner" or event.get("data", {}).get("role") == "planner" for event in all_delta_calls)
        session.update(checks=checks, final_watch=final_watch, receipts={"parent": parent_receipt, "exact_retry": exact_retry,
                       "renamed_retry": renamed_retry, "second": second_receipt, "final_retry": final_retry, "unrelated": unrelated},
                       budget_after=call("/api/collaboration")["budget"], delta_model_calls=len(all_delta_calls))
        save("live-ingestion-acceptance", session)
        print(json.dumps({"checks": checks, "seed_run_id": rid, "delta_runs": [first_delta["id"], second_delta["id"]], "watch_id": watch_id,
                          "delta_model_calls": len(all_delta_calls)}, ensure_ascii=False), flush=True)
        if not all(checks.values()):
            raise RuntimeError("Actual acceptance failed checks are retained; not relabelled as success")
    except BaseException as error:
        session.update(checks=checks, error=type(error).__name__ + ": " + str(error))
        save("live-ingestion-incomplete", session)
        if watch_id:
            try:
                call("/api/live-cases/" + watch_id + "/pause", {})
            except Exception:
                pass
        raise


if __name__ == "__main__":
    main()
