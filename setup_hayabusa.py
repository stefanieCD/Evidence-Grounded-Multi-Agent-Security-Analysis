"""Install a SHA-256-pinned official release; never silently update rules."""
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import sys
import tempfile
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from agentguard import hayabusa_adapter as adapter


def install():
    target = adapter.platform_id()
    if target not in adapter.ASSETS:
        raise SystemExit("No pinned official asset for this platform")
    home = adapter.home()
    home.mkdir(parents=True, exist_ok=True)
    name = "hayabusa-" + adapter.VERSION + "-" + target + ".zip"
    archive = home / name
    if not archive.is_file() or adapter.file_sha(archive) != adapter.ASSETS[target]:
        with urllib.request.urlopen(adapter.SOURCE + "/releases/download/v" + adapter.VERSION + "/" + name, timeout=60) as response:
            with archive.with_suffix(".partial").open("wb") as stream:
                total = 0
                while True:
                    chunk = response.read(1024 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > 200 * 1024 * 1024:
                        raise ValueError("Archive exceeds download limit")
                    stream.write(chunk)
        os.replace(archive.with_suffix(".partial"), archive)
    if adapter.file_sha(archive) != adapter.ASSETS[target]:
        raise ValueError("Official release checksum mismatch; nothing executed")
    with tempfile.TemporaryDirectory(dir=home, prefix="install-") as temp:
        staging = Path(temp) / adapter.VERSION
        staging.mkdir()
        with zipfile.ZipFile(archive) as source:
            if sum(z.file_size for z in source.infolist()) > 400 * 1024 * 1024:
                raise ValueError("Expanded archive too large")
            for info in source.infolist():
                rel = PurePosixPath(info.filename)
                if rel.is_absolute() or ".." in rel.parts or "\\" in info.filename or ":" in info.filename or stat.S_ISLNK(info.external_attr >> 16):
                    raise ValueError("Unsafe archive member")
            source.extractall(staging)
        files = {p.relative_to(staging).as_posix(): adapter.file_sha(p) for p in sorted(staging.rglob("*")) if p.is_file()}
        binary = "hayabusa-" + adapter.VERSION + "-" + target + (".exe" if os.name == "nt" else "")
        (staging / binary).chmod(0o755)
        destination = home / adapter.VERSION
        if destination.exists():
            shutil.rmtree(destination)
        shutil.move(str(staging), str(destination))
    manifest = {"version": adapter.VERSION, "platform": target, "commit": adapter.COMMIT, "rules_commit": adapter.RULES_COMMIT,
                "archive_sha256": adapter.ASSETS[target], "source": adapter.SOURCE + "/tree/" + adapter.COMMIT, "files": files}
    (home / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(json.dumps(adapter.status(verify_files=True), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    install()
