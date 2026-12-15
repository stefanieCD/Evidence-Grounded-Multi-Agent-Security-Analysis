"""Explicitly run ONE paid collaboration smoke using saved local settings.

Requires a running local server, an already configured priced provider, and the
shared cumulative budget. Uses the named public synthetic baseline, not private
logs. No keys are read or copied by this script. This is functional evidence,
not an accuracy benchmark or a production Windows validation.
"""
import argparse
import json
from pathlib import Path
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-paid-smoke", action="store_true")
    parser.add_argument("--base", default="http://127.0.0.1:8765")
    args = parser.parse_args()
    if not args.run_paid_smoke:
        parser.error("requires --run-paid-smoke; this makes real model requests")
    if args.base != "http://127.0.0.1:8765":
        parser.error("this smoke targets only the local development server")
    def get(path):
        with urllib.request.urlopen(args.base+path, timeout=10) as response:
            return json.loads(response.read())
    boot, before = get("/api/bootstrap"), get("/api/collaboration")
    if boot["version"] != "0.7.0" or not before["api_available"]:
        raise RuntimeError("new metered workflow is unavailable")
    payload = {"scenario": "baseline", "mode": "api", "policy": "full", "orchestration": "multi_agent_v1",
        "objective": "审查这批认证日志与配置。按可独立验证的风险问题自主拆分任务，检查失败聚集、root成功登录、密码认证和管理监听，逐项复核候选；仅在证据矛盾或遗漏时请求补查。",
        "max_parallel": 2, "max_calls": 12, "budget_cny": 1, "deadline_seconds": 120}
    request = urllib.request.Request(args.base+"/api/runs", json.dumps(payload).encode(),
        {"Content-Type": "application/json", "X-CSRF-Token": boot["csrf_token"]}, method="POST")
    with urllib.request.urlopen(request, timeout=10) as response:
        rid = json.loads(response.read())["id"]
    print(json.dumps({"started": rid, "budget_cny": 1, "max_calls": 12}), flush=True)
    finish = time.monotonic()+160
    while time.monotonic() < finish:
        run = get("/api/runs/"+rid)
        if run.get("finished_at"):
            break
        time.sleep(1)
    else:
        raise TimeoutError("server did not produce a terminal record within the smoke wait")
    time.sleep(.3)
    after = get("/api/collaboration")
    output = ROOT/"output/v0.7.0"
    output.mkdir(exist_ok=True, parents=True)
    artifact = output/("live-run-"+rid+".json")
    artifact.write_text(json.dumps(run, ensure_ascii=False, indent=2), encoding="utf-8")
    collab = run["collaboration"]
    summary = {"app_version": run["app_version"], "run_id": rid, "status": run["status"],
        "scope": "Real model API on public synthetic authentication/configuration fixture; not production telemetry or an accuracy benchmark",
        "request": payload, "plan_source": collab["plan"]["source"], "metrics": collab["metrics"],
        "runtime_metrics": run["metrics"], "review_sources": [r["source"] for r in collab["review"]["rounds"]],
        "findings": len(run["findings"]), "audit": run["audit"], "usage": collab.get("usage"),
        "budget_before": before["budget"], "budget_after": after["budget"], "artifact": artifact.name}
    (output/"live-multiagent-smoke.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    if run["status"] != "completed" or not run["audit"]["valid"] or collab["plan"]["source"] != "model":
        raise SystemExit("smoke incomplete; preserved the actual result, never relabelled as success")


if __name__ == "__main__":
    main()
