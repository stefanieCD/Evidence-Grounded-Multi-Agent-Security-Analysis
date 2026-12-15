"""Exercise the running workbench with pinned public captures, no key handling.

Default demo is free. --mode api explicitly requests bounded provider runs.
Repeated invocation reconnects to the same durable dataset sessions; it does
not allocate fresh cases or reset cursors. Reports contain no source tokens.
"""
import argparse
import json
from pathlib import Path
import time
import urllib.request


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default="http://127.0.0.1:8765")
    parser.add_argument("--mode", choices=("demo", "api"), default="demo")
    parser.add_argument("--dataset", action="append")
    parser.add_argument("--output", default="output/v0.14.0/public-stream-acceptance.json")
    parser.add_argument("--timeout", type=int, default=1800)
    args = parser.parse_args()
    csrf = None
    def request(path, data=None):
        headers = {"Content-Type": "application/json"}
        if data is not None:
            headers["X-CSRF-Token"] = csrf
        req = urllib.request.Request(args.base + path, headers=headers,
            data=None if data is None else json.dumps(data).encode())
        with urllib.request.urlopen(req, timeout=30) as response:
            return json.load(response)
    bootstrap = request("/api/bootstrap")
    csrf = bootstrap["csrf_token"]
    before_budget = request("/api/collaboration")["budget"]
    catalog = request("/api/public-datasets")["datasets"]
    names = args.dataset or [row["id"] for row in catalog]
    ids, created = [], []
    for name in names:
        value = request("/api/public-streams", {"dataset_id": name, "mode": args.mode,
            "fault_profile": "resilience", "interval_seconds": 1, "max_auto_runs": 6,
            "max_calls": 12, "max_parallel": 3, "budget_cny": .5 if args.mode == "api" else 0,
            "deadline_seconds": 180, "hayabusa_mode": "auto"})
        ids.append(value["session"]["id"])
        created.append({"dataset_id": name, "session_id": value["session"]["id"], "duplicate_start": value["duplicate"]})
    deadline, previous = time.monotonic() + args.timeout, None
    while True:
        sessions = [s for s in request("/api/public-streams")["sessions"] if s["id"] in ids]
        status = [(s["dataset_id"], s["status"], s["stage"], s["progress"]["sent_batches"], s["stats"]["auto_runs"], s["stats"]["model_calls"]) for s in sessions]
        if status != previous:
            print(json.dumps(status, ensure_ascii=False), flush=True)
            previous = status
        if all(s["status"] in ("completed", "attention") for s in sessions) or time.monotonic() > deadline:
            break
        time.sleep(2)
    watches = {w["id"]: w for w in request("/api/live-cases")["watches"]}
    rows = []
    for session in sessions:
        watch = watches.get(session.get("watch_id"), {})
        retired = {row["run_id"] for row in (session.get("retired_seed_runs") or [])}
        run_ids = {session.get("seed_run_id"), session.get("latest_run_id")}
        run_ids.update(e.get("run_id") for e in session["timeline"])
        run_ids.update(e.get("run_id") for e in watch.get("timeline", []))
        details = [request("/api/runs/" + rid) for rid in sorted(rid for rid in run_ids if rid)]
        summaries = []
        for run in details:
            investigation = run.get("collaboration", {}).get("investigation", {})
            summaries.append({"id": run["id"], "status": run["status"], "audit": run.get("audit"),
                "retired_preparation": run["id"] in retired,
                "model_calls": run.get("metrics", {}).get("model_calls", 0),
                "issues": [{k: issue.get(k) for k in ("id", "kind", "status")} for issue in investigation.get("issues", [])],
                "delta": investigation.get("live_delta"), "metrics": run.get("metrics"),
                "hayabusa": run.get("windows_case", {}).get("source", {}).get("hayabusa_job_id")})
        rows.append({"session": session, "watch": watch, "runs": summaries})
    report = {"version": bootstrap["version"], "scope": "Original public lab captures, fresh bounded agent analysis; no physical Windows host assertion",
        "requested_mode": args.mode, "created": created, "budget_before": before_budget,
        "budget_after": request("/api/collaboration")["budget"], "results": rows,
        "passed": all(s["status"] == "completed" for s in sessions) and
            all((r["retired_preparation"] and r["status"] == "failed" and r["model_calls"] == 0)
                or (r["audit"] and r["audit"].get("valid")) for row in rows for r in row["runs"])}
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"report": str(out.resolve()), "passed": report["passed"]}, ensure_ascii=False), flush=True)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
