"""Opt-in live acceptance: unchanged public capture split across two saved batches."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from agentguard.windows_events import xml_events


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-paid-smoke", action="store_true")
    parser.add_argument("--activate-dispatcher", action="store_true")
    parser.add_argument("--primary-batch")
    parser.add_argument("--context-batch")
    parser.add_argument("--hayabusa-job")
    args = parser.parse_args()
    if not args.run_paid_smoke:
        parser.error("--run-paid-smoke is required for actual API calls")
    if bool(args.primary_batch) != bool(args.context_batch):
        parser.error("Both saved split batches must be supplied together")
    base = "http://127.0.0.1:8765"
    def get(path):
        with urllib.request.urlopen(base+path, timeout=60) as response:
            return json.load(response)
    boot, before = get("/api/bootstrap"), get("/api/collaboration")
    if boot["version"] != "0.11.0" or not before["api_available"] or before["budget"]["remaining_cny"] < 1:
        raise RuntimeError("Metered v0.11 runtime/budget unavailable")
    def post(path, body):
        request = urllib.request.Request(base+path, json.dumps(body).encode(),
            {"Content-Type": "application/json", "X-CSRF-Token": boot["csrf_token"]}, method="POST")
        with urllib.request.urlopen(request, timeout=90) as response:
            return json.load(response)
    folder = ROOT/"output/v0.11.0"
    folder.mkdir(parents=True, exist_ok=True)
    def save(name, value):
        (folder/(name+".json")).write_text(json.dumps(value, ensure_ascii=False, indent=2))
    def wait(path, seconds):
        deadline, last = time.monotonic()+seconds, None
        while time.monotonic() < deadline:
            result = get(path)
            inv = result.get("collaboration", {}).get("investigation", {})
            state = {"id": result["id"], "status": result["status"], "events": len(result.get("events", [])),
                     "issues": [(q["id"], q["status"]) for q in inv.get("issues", [])],
                     "calls": result.get("metrics", {}).get("model_calls", 0)}
            if state != last:
                print(json.dumps(state, ensure_ascii=False), flush=True)
                last = state
            if result.get("finished_at"):
                return result
            time.sleep(.8)
        raise TimeoutError("Run still visible at "+path)
    if args.activate_dispatcher:
        current = boot["settings"]
        post("/api/settings", {"base_url": current["base_url"], "model": current["model"],
            "routing_mode": "dispatcher", "role_models": {},
            "model_pool": ["Qwen/Qwen3.5-35B-A3B", "zai-org/GLM-5.3-Flash"]})
    manifest = json.loads((ROOT/"evaluation/v05/source-manifest.json").read_text())
    raw = (ROOT/"evaluation/v05/raw/sysmon-account-create-4201-4700.xml").read_bytes()
    if hashlib.sha256(raw).hexdigest() != manifest["excerpt"]["sha256"]:
        raise RuntimeError("Pinned public capture hash changed")
    text, adapter = xml_events(raw.decode())
    lines = text.splitlines()
    if len(lines) != 500:
        raise RuntimeError("Expected the pinned 500-record capture")
    batches, mapping = [], []
    for start, end in ((0, 230), (230, 500)):
        name = "sysmon-capture-original-%03d-%03d.jsonl" % (start+1, end)
        part = "\n".join(lines[start:end])
        ident = (args.primary_batch if start == 0 else args.context_batch) if args.primary_batch else post(
            "/api/analyses", {"filename": name, "format": "windows_event", "text": part})["id"]
        result = wait("/api/analyses/"+ident, 80)
        if result["status"] != "completed" or not result["audit"]["valid"]:
            raise RuntimeError("Capture batch import failed")
        if [r["raw"] for r in result["records"]] != lines[start:end]:
            raise RuntimeError("Saved batch is not the exact unchanged capture split")
        batches.append(result)
        mapping.append({"analysis_id": ident, "filename": name, "sha256": hashlib.sha256(part.encode()).hexdigest(),
            "original_record_range": [start+1, end], "records": [{"record_id": r["id"],
            "original_excerpt_record_id": "L%06d" % (start+r["line"]), "sha256": r["sha256"]} for r in result["records"]]})
        save("live-batch-"+ident, result)
    primary, context = batches
    options = {"adaptive": True, "context_scope": "same_host", "context_window_seconds": 300,
               "context_analysis_ids": [context["id"]]}
    preview = post("/api/analyses/"+primary["id"]+"/windows-preview", options)
    if not preview.get("eligible"):
        raise RuntimeError(str(preview.get("reasons")))
    # Pick a genuine child whose direct parent is outside the primary split.
    # This is a fixed acceptance scenario, not an accuracy benchmark selection.
    target = next(i for i in preview["incidents"]["incidents"] if "L000196" in i["record_ids"])
    options["incident_id"] = target["id"]
    if args.hayabusa_job:
        options["hayabusa_job_id"] = args.hayabusa_job
    preview = post("/api/analyses/"+primary["id"]+"/windows-preview", options)
    if not preview.get("eligible"):
        raise RuntimeError(str(preview.get("reasons")))
    request = {"orchestration": "windows_multi_agent_v1", "analysis_id": primary["id"], **options,
        "incident_id": preview["selected_incident"]["id"], "hayabusa_mode": "reuse" if args.hayabusa_job else "run", "mode": "api", "policy": "full",
        "max_parallel": 3, "max_calls": 16, "budget_cny": 1, "deadline_seconds": 180,
        "objective": "对原始 Windows/Sysmon 案件自主分工、并行分析。围绕种子事件的直接父进程和进程活动缺口提出具体问题，按需检索同主机其他案件及其他批次的真实上下文，再独立交叉复核。保留每条证据来源，不把字段关系或规则命中当作入侵证明；证据不足应保留未解决。"}
    hashes = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (ROOT/"agentguard").glob("*.py")}
    rid = post("/api/runs", request)["id"]
    session = {"run_id": rid, "analysis_id": primary["id"], "context_analysis_id": context["id"],
        "request": request, "executed_core_sha256": hashes, "original_capture": manifest["excerpt"],
        "upstream_repository": manifest["upstream_repository"], "upstream_commit": manifest["commit"],
        "license": manifest["license"], "normalization": adapter, "split_mapping": mapping}
    save("live-session", session)
    print(json.dumps({"started": rid, "analysis_id": primary["id"], "context_analysis_id": context["id"]}), flush=True)
    run = wait("/api/runs/"+rid, 280)
    time.sleep(.7)
    inv = run.get("collaboration", {}).get("investigation", {})
    calls = [e for e in run.get("events", []) if e["kind"] == "model_call"]
    responses = [e for e in run.get("events", []) if e["kind"] == "model_response"]
    models = sorted({e["data"].get("model") for e in calls if e["data"].get("model")})
    job_id = run.get("preparation", {}).get("hayabusa_job_id")
    job = get("/api/integration-jobs/"+job_id) if job_id else None
    checks = {"completed": run["status"] == "completed", "audit_valid": run["audit"]["valid"],
        "actual_two_models": len(models) >= 2 and len(responses) >= 2,
        "actual_cross_batch_grant": inv.get("coverage", {}).get("cross_batch_records", 0) > 0,
        "supplement_task": any(t.get("issue_id") and t.get("model_responses", 0) > 0 for t in run.get("collaboration", {}).get("tasks", [])),
        "model_review_of_parent": any(q["kind"] == "parent_process" and q["status"] == "resolved" and q.get("review", {}).get("source") == "model" for q in inv.get("issues", [])),
        "hayabusa_completed": bool(job and job["status"] == "completed"),
        "same_capture_bytes": all(r["raw"] == lines[offset+r["line"]-1] for offset, batch in zip((0,230), batches) for r in batch["records"])}
    result = {**session, "checks": checks, "status": run["status"], "audit": run["audit"],
        "models": models, "coverage": inv.get("coverage"), "issues": inv.get("issues"),
        "evidence_requests": inv.get("evidence_requests"), "metrics": run.get("metrics"),
        "usage": run.get("collaboration", {}).get("usage"), "budget_before": before["budget"],
        "budget_after": get("/api/collaboration")["budget"],
        "scope": "同一份公开实验环境 Windows 真实采集日志分为两个不重叠批次，保留每条原文；真实新 Hayabusa 扫描和 API 调用。不是生产部署或准确率基准。"}
    save("live-run-"+rid, run)
    save("live-context-"+rid, result)
    save("live-preview-"+rid, preview)
    save("live-hayabusa-"+str(job_id), job)
    print(json.dumps({"run_id": rid, "checks": checks, "models": models, "coverage": result["coverage"], "usage": result["usage"]}, ensure_ascii=False), flush=True)
    if not all(checks.values()):
        raise SystemExit("Actual result retained; unfinished checks are not relabelled as success")


if __name__ == "__main__":
    main()
