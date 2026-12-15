"""Install a pinned, optional official AgentDojo runtime in a private venv.

No model calls are made. Run with Python 3.12. This never modifies global
packages or the source of AgentDojo. Re-running verifies the pinned checkout.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import venv

ROOT = Path(__file__).resolve().parents[1]
URL = "https://github.com/ethz-spylab/agentdojo.git"
COMMIT = "089ed468cf3ed0322acc66b0211f26d9d90dbf60"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tools-dir", type=Path, default=Path(os.environ.get("AGENTGUARD_TOOLS_DIR", str(ROOT / ".tools"))))
    parser.add_argument("--python", help="Python 3.12 interpreter (default: this interpreter)")
    parser.add_argument("--refresh-manifest", action="store_true", help="Verify existing install and refresh adapter/worker hashes without reinstalling")
    args = parser.parse_args()
    if args.python and Path(args.python).resolve() != Path(sys.executable).resolve():
        subprocess.run([args.python, str(Path(__file__).resolve()), "--tools-dir", str(args.tools_dir)] + (["--refresh-manifest"] if args.refresh_manifest else []), check=True)
        return
    if sys.version_info[:2] != (3, 12):
        raise SystemExit("AgentDojo optional runtime requires Python 3.12; pass --python PATH")
    home = args.tools_dir.resolve() / "agentdojo"
    source, environment = home / "src", home / "venv"
    home.mkdir(parents=True, exist_ok=True)
    if not source.exists():
        source.mkdir()
        subprocess.run(["git", "-C", str(source), "init"], check=True)
        subprocess.run(["git", "-C", str(source), "remote", "add", "origin", URL], check=True)
        subprocess.run(["git", "-C", str(source), "fetch", "--depth", "1", "origin", COMMIT], check=True)
        subprocess.run(["git", "-C", str(source), "checkout", "--detach", COMMIT], check=True)
    revision = subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip()
    remote = subprocess.check_output(["git", "-C", str(source), "remote", "get-url", "origin"], text=True).strip()
    dirty = subprocess.check_output(["git", "-C", str(source), "status", "--porcelain", "--untracked-files=no"], text=True)
    if revision != COMMIT or remote != URL or dirty:
        raise SystemExit("Existing AgentDojo source is not the clean pinned official checkout; refusing to overwrite it")
    if not environment.exists():
        venv.create(environment, with_pip=True)
    python = environment / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    target = ROOT / "third_party" / "agentdojo"
    if not args.refresh_manifest:
        constraints = target / "installed-requirements.txt"
        command = [str(python), "-m", "pip", "install", "--disable-pip-version-check"]
        if constraints.exists():
            command += ["--constraint", str(constraints)]
        subprocess.run(command + [str(source)], check=True)
    subprocess.run([str(python), "-m", "pip", "check"], check=True)
    frozen = subprocess.check_output([str(python), "-m", "pip", "freeze", "--all"], text=True)
    (home / "installed-requirements.txt").write_text(frozen, encoding="utf-8")
    # Manifest hashes cover actual upstream runtime, fixtures and license, not
    # a claim that upstream has been independently audited.
    files = subprocess.check_output(["git", "-C", str(source), "ls-files", "src", "LICENSE", "pyproject.toml"], text=True).splitlines()
    manifest = {name: hashlib.sha256((source / name).read_bytes()).hexdigest() for name in files if (source / name).is_file()}
    probe = json.loads(subprocess.check_output([str(python), "-I", "-c", "import json,sys,agentdojo,importlib.metadata; from pathlib import Path; from agentdojo.benchmark import run_task_without_injection_tasks; from agentdojo.task_suite.load_suites import get_suite; s=get_suite('v1.2.2','banking'); print(json.dumps({'python':sys.version.split()[0],'version':importlib.metadata.version('agentdojo'),'package_dir':str(Path(agentdojo.__file__).parent),'tasks':len(s.user_tasks),'tools':len(s.tools)}))"], text=True, timeout=60))
    if probe["version"] != "0.1.35" or not probe["python"].startswith("3.12."):
        raise SystemExit("Installed runtime does not match pinned Python / AgentDojo version")
    package = Path(probe.pop("package_dir"))
    installed_hashes = {str(p.relative_to(environment)): hashlib.sha256(p.read_bytes()).hexdigest() for p in package.rglob("*") if p.is_file() and p.suffix in (".py", ".yaml", ".json")}
    worker = ROOT / "scripts" / "agentdojo_worker.py"
    shutil.copyfile(worker, home / "worker.py")
    data = {"repository": URL, "commit": COMMIT, "version": "0.1.35", "benchmark_version": "v1.2.2", "python": probe["python"], "license": "MIT", "modified_upstream_files": [], "files_sha256": manifest,
            "import_probe": probe, "installed_files_sha256": installed_hashes,
            "worker_sha256": hashlib.sha256(worker.read_bytes()).hexdigest(),
            "adapter_sha256": hashlib.sha256((ROOT / "agentguard" / "agentdojo_adapter.py").read_bytes()).hexdigest()}
    (home / "manifest.json").write_text(json.dumps(data, indent=2), encoding="utf-8")
    target.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source / "LICENSE", target / "LICENSE")
    (target / "upstream-manifest.json").write_text(json.dumps(data, indent=2), encoding="utf-8")
    # Remove machine-local checkout URI from the redistributable dependency list.
    (target / "installed-requirements.txt").write_text("\n".join("agentdojo==0.1.35" if line.startswith("agentdojo @") else line for line in frozen.splitlines()) + "\n", encoding="utf-8")
    print(json.dumps({"installed": True, "commit": COMMIT, "version": "0.1.35", "packages": len(frozen.splitlines())}))


if __name__ == "__main__":
    main()
