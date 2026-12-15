"""Build the Windows x64 portable release from allowlisted project inputs.

No model requests, installation, or private configuration export. Downloaded
official runtimes must already be present in output/release-cache and match
the pinned checksums. The source working directory is never initialized anew.
"""
import hashlib
import json
from pathlib import Path, PurePosixPath
import shutil
import stat
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from agentguard import __version__
from agentguard import hayabusa_adapter

PYTHON_VERSION = "3.13.17"
PYTHON_ARCHIVE = "python-3.13.17-embed-amd64.zip"
PYTHON_SHA256 = "9e35319bffedab8b36ad44d8f377cb4f1733bcec257a0b6d04d94f01486ddb38"
HAYABUSA_SOURCE = "hayabusa-daa14e3-source.tar.gz"
HAYABUSA_SOURCE_SHA256 = "76bcc54599d1abccad03cdc1cb2e7ce9c0b9bd91702a9519980c093b6e245c03"


def sha(path):
    with path.open("rb") as reader:
        h = hashlib.sha256()
        for chunk in iter(lambda: reader.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def extract_pinned(archive, expected, destination):
    if sha(archive) != expected:
        raise ValueError("Official archive checksum mismatch: " + archive.name)
    with zipfile.ZipFile(archive) as source:
        if sum(x.file_size for x in source.infolist()) > 400 * 1024 * 1024:
            raise ValueError("Expanded release exceeds size limit")
        for info in source.infolist():
            rel = PurePosixPath(info.filename)
            if rel.is_absolute() or ".." in rel.parts or "\\" in info.filename or ":" in info.filename or stat.S_ISLNK(info.external_attr >> 16):
                raise ValueError("Unsafe official archive entry")
        source.extractall(destination)


def main():
    cache = ROOT / "output/release-cache"
    output = ROOT / "output"
    for filename in (PYTHON_ARCHIVE, "hayabusa-4.2.0-win-x64.zip", HAYABUSA_SOURCE):
        if not (cache / filename).is_file():
            raise SystemExit("Missing pinned release input in output/release-cache: " + filename)
    archive = output / ("协证卫士_v" + __version__ + "_Windows一键启动完整版.zip")
    with tempfile.TemporaryDirectory(prefix="agentguard-release-") as temporary:
        stage = Path(temporary) / "协证卫士"
        stage.mkdir()
        from scripts.package import collect
        for name, data in collect().items():
            target = stage / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        (stage / "启动说明.txt").write_text((ROOT / "WINDOWS_README.md").read_text(encoding="utf-8"),
                                             encoding="utf-8-sig")
        python = stage / "runtime/python"
        extract_pinned(cache / PYTHON_ARCHIVE, PYTHON_SHA256, python)
        # Keep isolated search paths; no global site-packages or pip needed.
        (python / "python313._pth").write_bytes(b"python313.zip\r\n.\r\n..\\..\r\n")
        home = stage / ".tools/hayabusa"
        hay = home / hayabusa_adapter.VERSION
        hay_archive = "hayabusa-4.2.0-win-x64.zip"
        extract_pinned(cache / hay_archive, hayabusa_adapter.ASSETS["win-x64"], hay)
        manifest = {"version": hayabusa_adapter.VERSION, "platform": "win-x64", "commit": hayabusa_adapter.COMMIT,
                    "rules_commit": hayabusa_adapter.RULES_COMMIT, "archive_sha256": hayabusa_adapter.ASSETS["win-x64"],
                    "source": hayabusa_adapter.SOURCE + "/tree/" + hayabusa_adapter.COMMIT,
                    "files": {p.relative_to(hay).as_posix(): sha(p) for p in sorted(hay.rglob("*")) if p.is_file()}}
        (home / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        source_archive = cache / HAYABUSA_SOURCE
        if sha(source_archive) != HAYABUSA_SOURCE_SHA256:
            raise ValueError("Pinned Hayabusa source archive mismatch")
        shutil.copyfile(source_archive, stage / "third_party/hayabusa" / HAYABUSA_SOURCE)
        rows = {}
        for path in sorted(stage.rglob("*")):
            if not path.is_file():
                continue
            if path.name in ("settings.json", ".env") or path.suffix.lower() in (".pem", ".key"):
                raise ValueError("Private configuration accidentally selected")
            data = path.read_bytes()
            rows[path.relative_to(stage).as_posix()] = hashlib.sha256(data).hexdigest()
        release = {"schema_version": 1, "app_version": __version__, "target": "Windows 10/11 x64",
                   "launcher": "启动协证卫士.bat", "files": rows, "history": [], "budget_baseline": None,
                   "python": {"version": PYTHON_VERSION, "sha256": PYTHON_SHA256,
                              "url": "https://www.python.org/ftp/python/3.13.17/" + PYTHON_ARCHIVE,
                              "release_page": "https://www.python.org/downloads/release/python-31317/",
                              "modification": "Only python313._pth adds the project root; upstream binaries unchanged."},
                   "hayabusa": {"version": "4.2.0", "sha256": hayabusa_adapter.ASSETS["win-x64"],
                                "source_commit": hayabusa_adapter.COMMIT, "source_archive_sha256": HAYABUSA_SOURCE_SHA256},
                   "optional_external": ["AgentDojo: full Python 3.12 + Git + network installer", "Windows live packet capture: Wireshark/Npcap", "Remote HTTPS certificate generation: OpenSSL or supplied certificates"],
                   "not_included": ["API keys", "collector tokens", "private TLS certificates", "live source/capture auto-resume state", "machine-specific macOS virtual environments"],
                   "verification_boundary": "Official Windows payload hashes and extracted-source smoke tests; Windows-native execution has not been tested on this macOS build host."}
        (stage / "RELEASE_MANIFEST.json").write_text(json.dumps(release, ensure_ascii=False, indent=2), encoding="utf-8")
        partial = archive.with_suffix(".zip.partial")
        with zipfile.ZipFile(partial, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
            for path in sorted(stage.rglob("*")):
                if not path.is_file():
                    continue
                info = zipfile.ZipInfo("协证卫士/" + path.relative_to(stage).as_posix(), (2026, 10, 26, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = (0o755 if path.suffix == ".command" else 0o644) << 16
                z.writestr(info, path.read_bytes())
        partial.replace(archive)
    summary = {"archive": str(archive), "sha256": sha(archive), "bytes": archive.stat().st_size,
               "files": len(rows) + 1, "user_state_included": False}
    archive.with_suffix(".zip.sha256").write_text(summary["sha256"] + "  " + archive.name + "\n", encoding="utf-8")
    (output / "windows-release-build.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
