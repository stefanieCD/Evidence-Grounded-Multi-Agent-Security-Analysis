"""Explicit paid Windows pipeline validation on pinned PUBLIC capture files.

Never reads credentials. Imports exact archived XML, executes real Hayabusa via
the pipeline, and uses the server's bounded, metered model workflow. Laboratory
capture validation is not a production Windows deployment or accuracy estimate.
"""
import argparse
import hashlib
import json
from pathlib import Path
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
BASE = "http://127.0.0.1:8765"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-paid-smoke", action="store_true")
    parser.add_argument("--dataset", choices=("sysmon", "security", "cleared"), required=True)
    args = parser.parse_args()
    if not args.run_paid_smoke:
        parser.error("requires --run-paid-smoke; this makes real model requests")
    def get(path):
        with urllib.request.urlopen(BASE + path, timeout=20) as response:
            return json.loads(response.read())
    boot, before = get("/api/bootstrap"), get("/api/collaboration")
    if boot["version"] != "0.8.0" or not before["api_available"]:
        raise RuntimeError("Windows metered workflow is unavailable")
    def post(path, data):
        request = urllib.request.Request(BASE + path, json.dumps(data).encode(),
            {"Content-Type": "application/json", "X-CSRF-Token": boot["csrf_token"]}, method="POST")
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.loads(response.read())
    def wait(path, seconds):
        deadline, previous = time.monotonic() + seconds, None
        while time.monotonic() < deadline:
            result = get(path)
            state = (result["status"], result.get("preparation", {}).get("stages", [{}])[-1].get("stage")
                     if result.get("preparation", {}).get("stages") else None)
            if state != previous:
                print(json.dumps({"path": path, "status": state}, ensure_ascii=False), flush=True)
                previous = state
            if result.get("finished_at"):
                return result
            time.sleep(.7)
        raise TimeoutError("No terminal result; the actual run remains visible at " + path)
    manifest = json.loads((ROOT / "evaluation/v05/source-manifest.json").read_text())
    name = {"sysmon": "sysmon-account-create-4201-4700.xml", "security": "security-account-manipulation.xml",
            "cleared": "security-log-cleared.xml"}[args.dataset]
    provenance = manifest["excerpt"] if args.dataset == "sysmon" else next(
        row for row in manifest["original_files"] if row["local_path"].endswith(name))
    raw = (ROOT / "evaluation/v05/raw" / name).read_bytes()
    if hashlib.sha256(raw).hexdigest() != provenance["sha256"]:
        raise RuntimeError("Pinned public input differs")
    batch_id = post("/api/analyses", {"filename": name, "text": raw.decode("utf-8"), "format": "windows_xml"})["id"]
    batch = wait("/api/analyses/" + batch_id, 30)
    if batch["status"] != "completed" or not batch["audit"]["valid"]:
        raise RuntimeError("Original public capture did not import")
    if batch["provenance"]["import_adapter"]["original_sha256"] != provenance["sha256"]:
        raise RuntimeError("XML original bytes not retained")
    request = {"orchestration": "windows_multi_agent_v1", "analysis_id": batch_id, "hayabusa_mode": "run",
        "mode": "api", "policy": "full", "max_parallel": 3, "max_calls": 16, "budget_cny": 1, "deadline_seconds": 180,
        "objective": "依据案件中真实存在的角色和指标自主分派任务，尽可能并行核查 Windows 事件、Sysmon 进程与网络/DNS、跨引擎及同主机 GUID 关联。只引用宿主提供的完整证据与指标，优先复核较高风险及不同类型代表线索；区分合法操作、普通关系与待核查告警，不把外部引擎命中等同入侵。复核各任务候选，有明确矛盾或遗漏才请求有界补查。"}
    rid = post("/api/runs", request)["id"]
    print(json.dumps({"started": rid, "analysis_id": batch_id, "dataset": args.dataset}), flush=True)
    run = wait("/api/runs/" + rid, 300)
    # Finish is persisted before the shared reservation settlement/slot cleanup.
    time.sleep(.5)
    after = get("/api/collaboration")
    job_id = run["preparation"]["hayabusa_job_id"]
    job = get("/api/integration-jobs/" + job_id) if job_id else None
    folder = ROOT / "output/v0.8.0"
    folder.mkdir(parents=True, exist_ok=True)
    for filename, data in (("live-run-"+rid+".json", run), ("live-batch-"+batch_id+".json", batch),
                           ("live-hayabusa-"+str(job_id)+".json", job)):
        (folder / filename).write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    case, collab = run.get("windows_case", {}), run["collaboration"]
    summary = {"app_version": "0.8.0", "dataset": args.dataset, "run_id": rid, "analysis_id": batch_id,
        "hayabusa_job_id": job_id, "scope": "Public Windows event captures from Splunk Attack Range controlled laboratory; no production deployment or accuracy claim",
        "source_repository": manifest["upstream_repository"], "source_commit": manifest["commit"],
        "source_license": manifest["license"], "input": provenance, "status": run["status"],
        "records": len(batch["records"]), "selection": case.get("selection"), "coverage": case.get("coverage"),
        "hayabusa_engine": job.get("engine") if job else None, "hayabusa_audit": job.get("audit") if job else None,
        "plan_source": collab["plan"]["source"], "roles": sorted({t["role"] for t in collab["tasks"]}),
        "collaboration_metrics": collab["metrics"], "runtime_metrics": run["metrics"],
        "review_sources": [r["source"] for r in collab["review"]["rounds"]], "findings": len(run["findings"]),
        "audit": run["audit"], "usage": collab.get("usage"), "budget_before": before["budget"], "budget_after": after["budget"]}
    (folder / ("live-windows-"+args.dataset+".json")).write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({key: summary[key] for key in ("dataset", "run_id", "analysis_id", "hayabusa_job_id", "status", "records", "roles", "plan_source", "collaboration_metrics", "review_sources", "findings", "audit", "usage")}, ensure_ascii=False, indent=2))
    if run["status"] != "completed" or not run["audit"]["valid"] or collab["plan"]["source"] != "model":
        raise SystemExit("Actual result retained; pipeline not relabelled as successful model collaboration")


if __name__ == "__main__":
    main()
