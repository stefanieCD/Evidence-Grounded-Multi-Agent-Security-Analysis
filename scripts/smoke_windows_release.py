"""Extract and exercise the portable Windows release without any model calls.

On a non-Windows host this validates the exact archive's source, assets, data,
launcher and local HTTP workflows using the host Python. It does NOT claim to
execute the included Windows Python/Hayabusa binaries or BAT on Windows.
"""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import re
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from agentguard import __version__
DEFAULT_ZIP = ROOT / ("output/协证卫士_v" + __version__ + "_Windows一键启动完整版.zip")

GUARD = r'''
import ipaddress,json,os,runpy,sys
def audit(event,args):
    blocked=False
    if event=='socket.connect':
        try: blocked=not ipaddress.ip_address(args[1][0]).is_loopback
        except (ValueError,TypeError,IndexError): blocked=True
    elif event=='socket.getaddrinfo':
        blocked=args[0] not in ('127.0.0.1','::1','localhost',None)
    if blocked:
        with open(os.environ['PACKAGE_SMOKE_NETWORK_LOG'],'a',encoding='utf-8') as f:
            f.write(json.dumps({'event':event})+'\n')
        raise PermissionError('Release acceptance prohibits non-loopback networking')
sys.addaudithook(audit)
'''
LAUNCH = GUARD + r'''
target=sys.argv.pop(1)
sys.argv[0]=target
runpy.run_path(target,run_name='__main__')
'''
RESOURCES = GUARD + r'''
from pathlib import Path
sys.path.insert(0,sys.argv[1])
from agentguard.public_data import catalog,load_dataset
from agentguard.paired_data import catalog as paired_catalog,load_dataset as load_paired
from agentguard.traffic_engine import sample_catalog,load_sample
from agentguard.comparison_cases_v020 import build_comparison_cases
rows=[]
for meta in catalog()['datasets']:
    data=load_dataset(meta['id'])
    assert len(data['records'])==meta['event_count']
    rows.append({'id':meta['id'],'records':len(data['records'])})
paired=[]
for meta in paired_catalog()['datasets']:
    data=load_paired(meta['id'])
    paired.append({'id':meta['id'],'windows':len(data['windows']),'traffic':len(data['traffic'])})
traffic=[]
for meta in sample_catalog()['samples']:
    sample=load_sample(meta['id'])
    traffic.append({'id':meta['id'],'bytes':len(sample['raw'])})
data=load_dataset('splunk-sysmon-account')
text='\n'.join(json.dumps(r['event'],ensure_ascii=False) for r in data['records'])
print(json.dumps({'windows':rows,'paired':paired,'traffic':traffic,
  'comparison_cases':len(build_comparison_cases()),
  'request':{'filename':'public-sysmon-package.jsonl','format':'windows_event','text':text}},ensure_ascii=False))
'''


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def pe_machine(raw):
    if raw[:2] != b"MZ" or len(raw) < 64:
        return None
    offset = struct.unpack_from("<I", raw, 0x3c)[0]
    if offset + 6 > len(raw) or raw[offset:offset+4] != b"PE\0\0":
        return None
    return struct.unpack_from("<H", raw, offset+4)[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", nargs="?", type=Path, default=DEFAULT_ZIP)
    parser.add_argument("--report", type=Path, default=ROOT / ("output/v"+__version__+"/windows-release-acceptance.json"))
    args = parser.parse_args()
    archive_path = args.archive.resolve()
    checks = []

    def check(name, condition):
        if not condition:
            raise AssertionError(name)
        checks.append(name)

    result = {"archive": str(archive_path), "archive_sha256": sha(archive_path.read_bytes()),
              "scope": "Exact release extracted to a Chinese/space path; source launcher and local HTTP workflows run with host Python. Windows BAT, embedded EXE, Hayabusa EXE, native event collection and physical capture are not executed by this test.",
              "host_python": sys.version.split()[0], "checks": checks, "model_calls": 0}
    with tempfile.TemporaryDirectory(prefix="协证卫士 解压验收 ") as temporary:
        temp = Path(temporary)
        with zipfile.ZipFile(archive_path) as archive:
            entries = [x for x in archive.infolist() if not x.is_dir()]
            paths = [PurePosixPath(x.filename) for x in entries]
            check("archive_paths_safe", all(not p.is_absolute() and ".." not in p.parts and
                  "\\" not in str(p) and ":" not in str(p) for p in paths))
            check("no_archive_symlinks", all(not stat.S_ISLNK(x.external_attr >> 16) for x in entries))
            check("unique_windows_casefold_paths", len(paths) == len({str(p).casefold() for p in paths}))
            check("single_package_root", {p.parts[0] for p in paths} == {"协证卫士"})
            relative = {str(p.relative_to("协证卫士")) for p in paths}
            check("private_state_excluded", not any(n.startswith(".data/") for n in relative))
            check("settings_keys_and_live_sources_excluded", not any(
                Path(n).name.lower() in ("settings.json", ".env", "server-key.pem", "sources.json", "live-cases.json", "paired-replays.json", "socket-observers.json")
                or any(part in ("__pycache__", ".data-paired-inputs", ".traffic-inputs") for part in PurePosixPath(n).parts)
                or (".git" in PurePosixPath(n).parts and not n.startswith(".tools/hayabusa/4.2.0/rules/.git/"))
                for n in relative))
            check("complete_core_and_launcher_assets", all(n in relative for n in (
                "启动协证卫士.bat", "scripts/launch.py", "agentguard/server.py", "agentguard/static/index.html",
                "agentguard/static/collaboration-graph.js", "agentguard/static/comparison.js", "THIRD_PARTY.md",
                "agentguard/collectors/windows.ps1", "agentguard/collectors/windows-traffic.ps1",
                "runtime/python/python.exe", "RELEASE_MANIFEST.json")))
            archive.extractall(temp)
        project = temp / "协证卫士"
        manifest = json.loads((project / "RELEASE_MANIFEST.json").read_text(encoding="utf-8"))
        declared = manifest["files"]
        check("manifest_lists_all_payload_files", set(declared) == relative - {"RELEASE_MANIFEST.json"})
        for name, expected in declared.items():
            check("manifest_sha256:" + name, sha((project / name).read_bytes()) == expected)
        result["manifest_files"] = len(declared)
        bat = (project / "启动协证卫士.bat").read_bytes()
        check("bat_has_windows_line_endings", b"\r\n" in bat and b"\n" not in bat.replace(b"\r\n", b""))
        check("bat_uses_bundled_runtime", b"runtime\\python\\python.exe" in bat and b"launch.py" in bat)
        check("python_binary_is_windows_x64", pe_machine((project / "runtime/python/python.exe").read_bytes()) == 0x8664)
        check("embedded_standard_library_present", bool(list((project / "runtime/python").glob("python3*.zip"))))
        hayabusa_root = project / ".tools/hayabusa"
        hayabusa = json.loads((hayabusa_root / "manifest.json").read_text(encoding="utf-8"))
        check("hayabusa_pin_and_target", hayabusa["version"] == "4.2.0" and hayabusa["platform"] == "win-x64"
              and hayabusa["archive_sha256"] == "e8e49805bf94f5feb425cffae904f526257c1b6bf8dedfa07c28e9aa585a387b")
        engine_dir = hayabusa_root / "4.2.0"
        check("hayabusa_file_manifest_exact", set(hayabusa["files"]) == {p.relative_to(engine_dir).as_posix() for p in engine_dir.rglob("*") if p.is_file()})
        check("hayabusa_files_match_pin", all(sha((engine_dir / n).read_bytes()) == v for n, v in hayabusa["files"].items()))
        check("hayabusa_binary_is_windows_x64", pe_machine((engine_dir / "hayabusa-4.2.0-win-x64.exe").read_bytes()) == 0x8664)

        data = project / ".data"
        check("starts_without_personal_data", not data.exists())
        budget_before = (0, 0)

        environment = {k: v for k, v in os.environ.items() if not k.startswith("AGENTGUARD_")
                       and k not in ("PYTHONPATH", "PYTHONHOME", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")}
        network_log = temp / "network-attempts.jsonl"
        environment.update(PACKAGE_SMOKE_NETWORK_LOG=str(network_log), PYTHONDONTWRITEBYTECODE="1")

        def child(code, tail, timeout=45):
            completed = subprocess.run([sys.executable, "-I", "-B", "-c", code, *tail], cwd=project,
                                       env=environment, capture_output=True, text=True, encoding="utf-8", timeout=timeout)
            if completed.returncode:
                raise RuntimeError("Extracted package child failed: " + completed.stderr[-1800:])
            return completed.stdout

        probe = json.loads(child(LAUNCH, [str(project / "scripts/launch.py"), "--check", "--no-browser"]))
        check("source_launcher_import_check", probe["passed"] and probe["version"] == __version__ and probe["model_calls"] == 0)
        resources = json.loads(child(RESOURCES, [str(project)]))
        result["resource_validation"] = {k: v for k, v in resources.items() if k != "request"}
        check("all_public_resources_load", len(resources["windows"]) == 6 and len(resources["paired"]) == 2
              and len(resources["traffic"]) == 3 and resources["comparison_cases"] == 4)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        base = "http://127.0.0.1:" + str(port)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        boot = None
        process = None

        def get(path):
            with opener.open(base + path, timeout=30) as response:
                return json.load(response)

        def post(path, body):
            request = urllib.request.Request(base + path, json.dumps(body).encode("utf-8"),
                {"Content-Type": "application/json", "X-CSRF-Token": boot["csrf_token"]}, method="POST")
            with opener.open(request, timeout=45) as response:
                return json.load(response)

        def finished(path, timeout=90):
            end = time.monotonic() + timeout
            while time.monotonic() < end:
                value = get(path)
                if value.get("finished_at"):
                    return value
                time.sleep(.15)
            raise TimeoutError("Offline workflow did not finish")

        try:
            with (temp / "server.log").open("wb") as log:
                process = subprocess.Popen([sys.executable, "-I", "-B", "-c", LAUNCH,
                    str(project / "scripts/launch.py"), "--port", str(port), "--no-browser"],
                    cwd=project, env=environment, stdout=log, stderr=log)
            end = time.monotonic() + 30
            while time.monotonic() < end:
                try:
                    boot = get("/api/bootstrap")
                    break
                except OSError:
                    if process.poll() is not None:
                        raise RuntimeError("Extracted source launcher exited before HTTP startup")
                    time.sleep(.15)
            check("source_launcher_serves_correct_version", boot and boot["version"] == __version__)
            check("no_model_key_or_configuration_inherited", not boot["settings"]["has_key"] and not boot["settings"]["configured"])
            for path in ("/", "/static/comparison.js", "/static/collaboration-graph.js", "/static/traffic.js", "/api/collectors/windows.ps1"):
                with opener.open(base + path, timeout=10) as response:
                    check("http_asset:" + path, response.status == 200 and len(response.read()) > 100)
            check("http_windows_catalog", len(get("/api/public-datasets")["datasets"]) == 6)
            check("http_traffic_catalog", len(get("/api/traffic/samples")["samples"]) == 3)
            histories = get("/api/comparisons")
            check("no_history_copied", not histories["experiments"])
            budget = histories["budget"]
            check("empty_budget_on_start", budget["available"]
                  and (budget["estimated_cny"], budget["reserved_unknown_cny"]) == budget_before)
            receipt = post("/api/alert-workbench/gateway-demo", {"stage":"session"})
            alert = post("/api/alerts/" + receipt["first_alert_id"] + "/investigate", {})
            check("gateway_workbench", len(alert["review"]["roles"]["traffic_agent"]["flows"]) == 1)
            identifier = post("/api/analyses", resources["request"])["id"]
            analysis = finished("/api/analyses/" + identifier)
            check("offline_public_windows_analysis", analysis["status"] == "completed" and analysis["audit"]["valid"]
                  and len(analysis["records"]) == 80)
            run_id = post("/api/runs", {"orchestration": "windows_multi_agent_v1", "analysis_id": identifier,
                "adaptive": True, "hayabusa_mode": "skip", "mode": "demo", "max_parallel": 2})["id"]
            run = finished("/api/runs/" + run_id)
            check("offline_windows_collaboration", run["status"] == "completed" and run["audit"]["valid"]
                  and run["metrics"]["model_calls"] == 0)
            traffic = post("/api/traffic/samples/dpkt-http/analyze", {})
            check("offline_original_pcap_analysis", traffic["status"] == "completed" and traffic["audit"]["valid"])
            traffic_id = post("/api/runs", {"orchestration": "traffic_multi_agent_v1", "traffic_analysis_id": traffic["id"], "mode": "demo"})["id"]
            traffic_run = finished("/api/runs/" + traffic_id)
            check("offline_traffic_collaboration", traffic_run["status"] == "completed" and traffic_run["audit"]["valid"]
                  and traffic_run["metrics"]["model_calls"] == 0)
            result["offline_runs"] = [{"kind": "windows", "id": run_id, "audit_valid": run["audit"]["valid"]},
                                      {"kind": "traffic", "id": traffic_id, "audit_valid": traffic_run["audit"]["valid"]}]
            after = get("/api/collaboration")["budget"]
            check("offline_acceptance_does_not_spend", (after["estimated_cny"], after["reserved_unknown_cny"]) == budget_before)
            duplicate = child(LAUNCH, [str(project / "scripts/launch.py"), "--port", str(port), "--no-browser"])
            check("duplicate_start_reopens_verified_same_instance", "同一实例" in duplicate and str(port) in duplicate)
            check("first_server_survives_duplicate_start", process.poll() is None and get("/api/bootstrap")["version"] == __version__)
        finally:
            if process is not None and process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
        check("no_nonloopback_network_attempts", not network_log.exists() or not network_log.read_bytes())
    result.update(passed=True, check_count=len(checks))
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"passed": True, "checks": len(checks), "manifest_files": result["manifest_files"],
                      "model_calls": 0, "report": str(args.report.resolve())}, ensure_ascii=False))


if __name__ == "__main__":
    main()
