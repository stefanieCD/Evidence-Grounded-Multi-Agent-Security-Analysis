"""Opt-in, metered live acceptance using pinned public Windows captures.

This starts actual Hayabusa and model calls through the localhost application.
No credentials are read or stored by this script. Output is execution evidence,
not an accuracy benchmark or a claim of production Windows deployment.
"""
import argparse
import hashlib
import json
from pathlib import Path
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-paid-smoke", action="store_true")
    parser.add_argument("--dataset", choices=("sysmon", "security"), default="sysmon")
    parser.add_argument("--base-url", default="http://127.0.0.1:8765")
    args = parser.parse_args()
    if not args.run_paid_smoke:
        parser.error("--run-paid-smoke is required for actual metered model calls")
    if args.base_url != "http://127.0.0.1:8765":
        parser.error("acceptance is restricted to the local application")
    def get(path):
        with urllib.request.urlopen(args.base_url + path, timeout=30) as response:
            return json.load(response)
    boot, before = get("/api/bootstrap"), get("/api/collaboration")
    if boot["version"] != "0.9.0" or not before["api_available"]:
        raise RuntimeError("Adaptive metered runtime is not available")
    if before["budget"]["remaining_cny"] < 1:
        raise RuntimeError("Insufficient remaining cumulative budget")
    def post(path, body):
        request = urllib.request.Request(args.base_url + path, json.dumps(body).encode(),
            {"Content-Type": "application/json", "X-CSRF-Token": boot["csrf_token"]}, method="POST")
        with urllib.request.urlopen(request, timeout=60) as response:
            return json.load(response)
    def wait(path, timeout):
        deadline, last = time.monotonic() + timeout, None
        while time.monotonic() < deadline:
            run = get(path)
            investigation = run.get("collaboration", {}).get("investigation", {})
            state = {"id": run["id"], "status": run["status"],
                     "tasks": [(t["id"], t["status"]) for t in run.get("collaboration", {}).get("tasks", [])],
                     "issues": [(q["id"], q["status"]) for q in investigation.get("issues", [])],
                     "events": len(run.get("events", []))}
            if state != last:
                print(json.dumps(state, ensure_ascii=False), flush=True)
                last = state
            if run.get("finished_at"):
                return run
            time.sleep(.6)
        raise TimeoutError("Runtime remains visible at " + path)
    manifest = json.loads((ROOT / "evaluation/v05/source-manifest.json").read_text())
    name = "sysmon-account-create-4201-4700.xml" if args.dataset == "sysmon" else "security-account-manipulation.xml"
    provenance = manifest["excerpt"] if args.dataset == "sysmon" else next(
        row for row in manifest["original_files"] if row["local_path"].endswith(name))
    raw = (ROOT / "evaluation/v05/raw" / name).read_bytes()
    if hashlib.sha256(raw).hexdigest() != provenance["sha256"]:
        raise RuntimeError("Pinned public log hash mismatch")
    batch_id = post("/api/analyses", {"filename": name, "text": raw.decode(), "format": "windows_xml"})["id"]
    analysis = wait("/api/analyses/" + batch_id, 60)
    if analysis["status"] != "completed" or not analysis["audit"]["valid"]:
        raise RuntimeError("Public log import did not verify")
    preview = post("/api/analyses/" + batch_id + "/windows-preview", {"adaptive": True})
    if not preview.get("eligible"):
        raise RuntimeError("No eligible incident: " + str(preview.get("reasons")))
    request = {"orchestration": "windows_multi_agent_v1", "analysis_id": batch_id,
               "hayabusa_mode": "run", "adaptive": True,
               "incident_id": preview["selected_incident"]["id"],
               "mode": "api", "policy": "full", "max_parallel": 3, "max_calls": 16,
               "budget_cny": 1, "deadline_seconds": 180,
               "objective": "对自动聚合的案件分工并行分析，围绕父子进程、进程活动和账号上下文中的具体缺口提出问题。需要时申请只读补证，引用新增证据交叉复核；找不到依据应保留未解决，不把规则命中视为已确认攻击。"}
    rid = post("/api/runs", request)["id"]
    folder = ROOT / "output/v0.9.0"
    folder.mkdir(parents=True, exist_ok=True)
    session = {"run_id": rid, "analysis_id": batch_id, "dataset": args.dataset, "request": request}
    (folder / "live-session.json").write_text(json.dumps(session, ensure_ascii=False, indent=2))
    print(json.dumps({"started": rid, "analysis_id": batch_id, "incident_id": request["incident_id"]}), flush=True)
    run = wait("/api/runs/" + rid, 260)
    time.sleep(.5)
    job_id = run.get("preparation", {}).get("hayabusa_job_id")
    job = get("/api/integration-jobs/" + job_id) if job_id else None
    for name, data in (("live-run-" + rid, run), ("live-batch-" + batch_id, analysis),
                       ("live-preview-" + rid, preview), ("live-hayabusa-" + str(job_id), job)):
        (folder / (name + ".json")).write_text(json.dumps(data, ensure_ascii=False, indent=2))
    investigation = run.get("collaboration", {}).get("investigation", {})
    summary = {**session, "app_version": boot["version"], "status": run["status"],
               "source": {"repository": manifest["upstream_repository"], "commit": manifest["commit"],
                          "license": manifest["license"], "input": provenance,
                          "scope": "公开实验环境的真实 Windows 采集日志；非生产部署验证或检测准确率基准。"},
               "records": len(analysis["records"]), "incident_count": len(preview["incidents"]["incidents"]),
               "hayabusa_job_id": job_id, "investigation": investigation,
               "collaboration_metrics": run["collaboration"]["metrics"], "runtime_metrics": run["metrics"],
               "review_sources": [r["source"] for r in run["collaboration"]["review"]["rounds"]],
               "plan_source": run["collaboration"]["plan"]["source"], "audit": run["audit"],
               "usage": run["collaboration"].get("usage"), "budget_before": before["budget"],
               "budget_after": get("/api/collaboration")["budget"]}
    summary["checks"] = {"completed": run["status"] == "completed", "audit_valid": run["audit"]["valid"],
        "model_planning": summary["plan_source"] == "model", "hayabusa_completed": bool(job and job["status"] == "completed")}
    if args.dataset == "sysmon":
        summary["checks"].update(new_evidence=investigation.get("coverage", {}).get("new_records", 0) > 0,
            actual_supplement_tasks=any(t.get("issue_id") and t["status"] == "completed" for t in run["collaboration"]["tasks"]),
            explicit_model_question_answer=any(q.get("review", {}).get("source") == "model"
                and q.get("review", {}).get("status") == "addressed" for q in investigation.get("issues", [])))
    (folder / ("live-investigation-" + args.dataset + "-" + rid + ".json")).write_text(json.dumps(summary, ensure_ascii=False, indent=2))
    (folder / ("live-investigation-" + args.dataset + ".json")).write_text(json.dumps(summary, ensure_ascii=False, indent=2))
    print(json.dumps({k: summary[k] for k in ("run_id", "status", "records", "incident_count", "plan_source", "review_sources", "audit", "usage")}, ensure_ascii=False), flush=True)
    if not all(summary["checks"].values()):
        raise SystemExit("Actual partial result retained; not labelled as completed model acceptance")


if __name__ == "__main__":
    main()
