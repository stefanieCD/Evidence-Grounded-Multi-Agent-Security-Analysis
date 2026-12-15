"""Build the public source tree and local zipapp without reading user state."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import stat
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from agentguard import __version__

TOP = ("README.md", "THIRD_PARTY.md", "WINDOWS_README.md", "CHANGELOG.md",
       "启动协证卫士.command", "启动协证卫士.bat", "安装可选AgentDojo.bat",
       ".gitignore", ".gitattributes", "pyproject.toml")
DIRS = ("agentguard", "tests", "scripts", "examples", "evaluation", "third_party", "docs")
SUFFIXES = {".py", ".css", ".html", ".js", ".cjs", ".json", ".jsonl", ".md",
            ".yml", ".yaml", ".txt", ".ps1", ".xml", ".patch", ".png"}
ARCHIVES = {"agentguard/public_datasets/raw": {".gz", ".zip"},
            "agentguard/public_paired/excerpts": {".gz"}, "agentguard/public_traffic": {".pcap"}}
SKIP = {"__pycache__", "node_modules", "build", "dist", "runtime", "output", ".git", ".venv"}
PRIVATE = {"settings.json","alert_workbench.json","sources.json","feeds.json","integration-budget.json"}
STAMP = (2026, 12, 15, 0, 0, 0)


def sources(root=ROOT):
    """Only intentionally distributable paths. Never traverse config or outputs."""
    for name in TOP:
        path = root / name
        if path.is_symlink() or not path.is_file():
            raise ValueError("Missing or linked release input: " + name)
        yield name, path
    for folder in DIRS:
        todo = [root / folder]
        while todo:
            directory = todo.pop()
            if directory.is_symlink():
                raise ValueError("Linked directory in release inputs")
            for path in sorted(directory.iterdir()):
                name = path.relative_to(root).as_posix()
                if path.name.startswith(".") or path.name in SKIP or path.suffix in (".pyc", ".pyo"):
                    continue
                if path.is_symlink():
                    raise ValueError("Linked release input: " + name)
                if path.is_dir():
                    todo.append(path)
                    continue
                if (not path.is_file() or path.name.lower() in PRIVATE
                        or "\\" in name or ":" in name or any(ord(c) < 32 for c in name)):
                    raise ValueError("Unsafe release input: " + name)
                allowed = path.suffix in SUFFIXES or path.suffix in ARCHIVES.get(name.rsplit("/",1)[0],set())
                if not allowed and name != "evaluation/v04/OpenSSH_2k.log" and not (
                        name.startswith("third_party/") and path.name in ("LICENSE","NOTICE","UPSTREAM_LICENSE")):
                    if name != "agentguard/public_traffic/LICENSE" and name != "agentguard/_vendor/cachetools/LICENSE":
                        raise ValueError("Review unrecognized release input: " + name)
                yield name, path


def collect(root=ROOT):
    files, seen = {}, set()
    for name, path in sources(root):
        if name.casefold() in seen:
            raise ValueError("Case-insensitive file name collision: " + name)
        seen.add(name.casefold())
        data = path.read_bytes()
        if re.search(rb"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----|(?:github_pat_|gh[pousr]_|sk-)[A-Za-z0-9_-]{26,}", data):
            raise ValueError("Review possible private material: " + name)
        files[name] = data
    return files


def archive(path, files, executable=False):
    stage = path.with_suffix(path.suffix+".partial")
    with stage.open("wb") as stream:
        if executable:
            stream.write(b"#!/usr/bin/env python3\n")
        with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
            for name, data in sorted(files.items()):
                info = zipfile.ZipInfo(name, STAMP)
                info.create_system = 3
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = (stat.S_IFREG | (0o755 if name.endswith(".command") else 0o644)) << 16
                z.writestr(info, data)
    with zipfile.ZipFile(stage) as check:
        if check.testzip() or len(check.infolist()) != len(files):
            raise ValueError("Archive did not pass integrity checks")
    if executable:
        stage.chmod(0o755)
    stage.replace(path)
    checksum = sha256(path.read_bytes()).hexdigest()
    path.with_suffix(path.suffix + ".sha256").write_text(checksum+"  "+path.name+"\n", encoding="utf-8")
    print(json.dumps({"name":path.name, "files":len(files), "bytes":path.stat().st_size,
                      "sha256":checksum}, ensure_ascii=False))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=ROOT/"output")
    parser.add_argument("--source-only", action="store_true")
    args = parser.parse_args()
    files = collect()
    args.out.mkdir(parents=True, exist_ok=True)
    archive(args.out / ("AgentGuard-v"+__version__+"-source.zip"), files)
    if not args.source_only:
        app = {name:data for name,data in files.items() if name.startswith("agentguard/")}
        app.update({"agentguard/"+name:data for name,data in files.items() if name.startswith("third_party/")})
        app["agentguard/THIRD_PARTY.md"] = files["THIRD_PARTY.md"]
        app["agentguard/EVALUATION_DATA_LICENSE.md"] = files["evaluation/provenance.md"]
        app["__main__.py"] = b"from agentguard.server import main\nraise SystemExit(main())\n"
        archive(args.out / ("AgentGuard-v"+__version__+".pyz"), app, executable=True)


if __name__ == "__main__":
    main()
