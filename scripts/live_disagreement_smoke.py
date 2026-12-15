"""Metered acceptance of a real, previously sealed review disagreement."""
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
    parser.add_argument("--source-run", default="dc4b5aba0a4b4022")
    args = parser.parse_args()
    if not args.run_paid_smoke:
        parser.error("Explicit --run-paid-smoke required for metered model calls")
    base = "http://127.0.0.1:8765"
    def get(path):
        with urllib.request.urlopen(base+path, timeout=30) as response:
            return json.load(response)
    boot, limits = get("/api/bootstrap"), get("/api/collaboration")
    if boot["version"] != "0.10.0" or not limits["api_available"] or limits["budget"]["remaining_cny"] < 1:
        raise RuntimeError("Current metered continuation runtime is unavailable")
    def post(path, body):
        request = urllib.request.Request(base+path, json.dumps(body).encode(),
            {"Content-Type": "application/json", "X-CSRF-Token": boot["csrf_token"]}, method="POST")
        with urllib.request.urlopen(request, timeout=45) as response:
            return json.load(response)
    source = get("/api/runs/"+args.source_run)
    core_hashes = {name: hashlib.sha256((ROOT/"agentguard"/name).read_bytes()).hexdigest() for name in (
        "windows_adaptive.py", "windows_incidents.py", "windows_investigation_audit.py", "windows_runtime.py",
        "windows_multi_agent.py", "multi_agent.py", "model.py", "security.py")}
    source_file = ROOT/".data/runs"/(args.source_run+".json")
    original_hash = hashlib.sha256(source_file.read_bytes()).hexdigest()
    analysis_id = source["windows_case"]["source"]["analysis_id"]
    preview = post("/api/analyses/"+analysis_id+"/windows-preview", {"continuation_run_id": source["id"]})
    request = {"orchestration": "windows_multi_agent_v1", "continuation_run_id": source["id"],
               "mode": "api", "policy": "full", "max_parallel": 3, "max_calls": 12,
               "budget_cny": 1, "deadline_seconds": 180,
               "objective": "继续核查已封存运行中尚未解决的具体问题。依据原始字段对应关系和实际补证分配独立分析与交叉复核；区分父进程和祖父进程，不预设复核结论。证据不足时保留分歧，不将关系匹配视作攻击证明。"}
    rid = post("/api/runs", request)["id"]
    folder = ROOT/"output/v0.10.0"
    folder.mkdir(parents=True, exist_ok=True)
    def save(name, value):
        (folder/(name+".json")).write_text(json.dumps(value, ensure_ascii=False, indent=2))
    save("live-session", {"run_id": rid, "source_run_id": source["id"], "request": request, "executed_core_sha256": core_hashes})
    print(json.dumps({"started": rid, "source": source["id"]}), flush=True)
    deadline, last = time.monotonic()+260, None
    while time.monotonic() < deadline:
        run = get("/api/runs/"+rid)
        inv = run.get("collaboration", {}).get("investigation", {})
        state = {"id": rid, "status": run["status"], "events": len(run.get("events", [])),
                 "issues": [(q["id"], q["status"]) for q in inv.get("issues", [])],
                 "tasks": [(t["id"], t["status"]) for t in run.get("collaboration", {}).get("tasks", [])]}
        if state != last:
            print(json.dumps(state, ensure_ascii=False), flush=True)
            last = state
        if run.get("finished_at"):
            break
        time.sleep(.7)
    else:
        raise TimeoutError("Live run remains visible at /api/runs/"+rid)
    time.sleep(.7)
    save("live-run-"+rid, run)
    inv = run.get("collaboration", {}).get("investigation", {})
    checks = {"completed": run["status"] == "completed", "audit_valid": run["audit"]["valid"],
              "source_file_unchanged": hashlib.sha256(source_file.read_bytes()).hexdigest() == original_hash,
              "immutable_case": run.get("windows_case") == source["windows_case"],
              "followup_executed": any(r.get("task_ids") for r in inv.get("followup_rounds", [])),
              "actual_model_calls": run.get("metrics", {}).get("model_calls", 0) >= 2,
              "independent_worker_response": any(t.get("issue_id") and t.get("status") == "completed"
                  and t.get("model_responses", 0) > 0 for t in run.get("collaboration", {}).get("tasks", [])),
              "explicit_model_answer": all(q.get("status") == "resolved" and q.get("review", {}).get("source") == "model"
                                           for q in inv.get("issues", [])) and bool(inv.get("issues")),
              "history_retained": all(q.get("source_review", {}).get("status") == "unresolved"
                                      and bool(q.get("review_history"))
                                      for q in inv.get("issues", []))}
    summary = {"run_id": rid, "source_run_id": source["id"], "app_version": boot["version"],
               "executed_core_sha256": core_hashes,
               "analysis_id": analysis_id, "checks": checks, "status": run["status"], "audit": run["audit"],
               "coverage": inv.get("coverage"), "issues": inv.get("issues"), "followup_rounds": inv.get("followup_rounds"),
               "evidence_requests": inv.get("evidence_requests"), "metrics": run.get("metrics"),
               "usage": run.get("collaboration", {}).get("usage"), "budget_before": limits["budget"],
               "budget_after": get("/api/collaboration")["budget"],
               "scope": "已封存的公开 Windows/Sysmon 实验采集日志；真实新模型调用；复用原 Hayabusa 封存结果。"}
    save("live-disagreement-"+rid, summary)
    save("live-preview-"+rid, preview)
    print(json.dumps({"run_id": rid, "checks": checks, "coverage": summary["coverage"], "usage": summary["usage"]}, ensure_ascii=False), flush=True)
    if not all(checks.values()):
        raise SystemExit("Actual partial result retained; no forced success")


if __name__ == "__main__":
    main()
