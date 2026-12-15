"""Local portable launcher. No dependency download or model call is performed.

The Windows BAT prefers the bundled Python runtime. This entry point adds the
project explicitly to sys.path, including when Python's embedded ._pth is used.
"""
import argparse
import errno
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import urllib.error
import urllib.request
import webbrowser

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


class InstanceLock:
    """A process-lifetime OS lock; stale files never act as stale locks."""

    def __init__(self, path):
        self.path = Path(path)
        self.stream = None

    def acquire(self):
        stream = self.path.open("a+b")
        stream.seek(0, os.SEEK_END)
        if stream.tell() == 0:
            stream.write(b"0")
            stream.flush()
        stream.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            stream.close()
            if error.errno not in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
                raise
            return False
        self.stream = stream
        return True

    def close(self):
        if self.stream is None:
            return
        try:
            self.stream.seek(0)
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(self.stream.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.stream.fileno(), fcntl.LOCK_UN)
        finally:
            self.stream.close()
            self.stream = None


def prepare_data_directory(path):
    path = Path(path).resolve()
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    # Actually probe write access rather than relying on permissions metadata.
    with tempfile.TemporaryFile(dir=str(path)) as probe:
        probe.write(b"AgentGuard startup check")
    return path


def write_state(path, state):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(state, ensure_ascii=False), encoding="utf-8")
    temporary.replace(path)


def verified_existing_url(state_path, data_dir, timeout=10):
    """Open only a server matching this data directory's recorded instance.

    Merely responding on port 8765 or using the same product/version is not
    sufficient. The random instance token is checked by digest and never saved.
    """
    deadline = time.monotonic() + timeout
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    while True:
        try:
            state = json.loads(state_path.read_text(encoding="utf-8"))
            port = state.get("port")
            if (state.get("data_dir") != str(data_dir) or
                    not isinstance(port, int) or not 1 <= port <= 65535):
                raise ValueError("Startup state is not ready")
            url = "http://127.0.0.1:" + str(port)
            with opener.open(url + "/api/bootstrap", timeout=1) as response:
                raw = response.read(2 * 1024 * 1024 + 1)
                if len(raw) > 2 * 1024 * 1024:
                    raise ValueError("Unexpected bootstrap size")
                boot = json.loads(raw)
            token = boot.get("csrf_token")
            if (isinstance(token, str) and token and
                    hashlib.sha256(token.encode("utf-8")).hexdigest() == state.get("instance_digest")):
                return url + "/#workspace"
        except (OSError, ValueError, TypeError, urllib.error.URLError):
            pass
        if time.monotonic() >= deadline:
            return None
        time.sleep(.2)


def bind_server(data_dir, preferred_port, factory):
    """Bind atomically; never close or reuse a different application's port."""
    ports = [preferred_port]
    if preferred_port == 8765:
        # 8766 is the optional Windows collection gateway's default port.
        ports += list(range(8767, 8776))
    for port in ports:
        try:
            return factory(str(data_dir), port)
        except OSError as error:
            if error.errno != errno.EADDRINUSE and getattr(error, "winerror", None) != 10048:
                raise
    raise OSError("可用端口已被占用。请使用 --port 指定其他端口，或关闭占用端口的程序。")


def open_workspace(url):
    try:
        opened = webbrowser.open(url)
    except (OSError, webbrowser.Error):
        opened = False
    if not opened:
        print("浏览器未能自动打开，请复制上面的地址到浏览器。", flush=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description="协证卫士一键启动器")
    parser.add_argument("--data-dir", default=str(ROOT / ".data"))
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--check", action="store_true", help="检查核心导入与数据目录，不启动服务")
    args = parser.parse_args(argv)
    if sys.version_info < (3, 9):
        print("请先安装 Python 3.9 或更高版本。", file=sys.stderr)
        return 1
    if not 1 <= args.port <= 65535:
        parser.error("端口须为 1–65535")
    os.chdir(ROOT)
    lock = None
    server = None
    state_path = None
    try:
        from agentguard import __version__
        from agentguard.server import create_server
        data_dir = prepare_data_directory(args.data_dir)
        if args.check:
            print(json.dumps({"passed": True, "version": __version__,
                              "python": sys.version.split()[0], "data_writable": True,
                              "network_calls": 0, "model_calls": 0}, ensure_ascii=False), flush=True)
            return 0
        state_path = data_dir / ".launcher-state.json"
        lock = InstanceLock(data_dir / ".launcher.lock")
        if not lock.acquire():
            url = verified_existing_url(state_path, data_dir)
            if not url:
                print("此数据目录已有实例启动中或状态异常。请检查原启动窗口；本次不会重复启动。", file=sys.stderr)
                return 1
            print("已打开正在运行的同一实例：" + url, flush=True)
            if not args.no_browser:
                open_workspace(url)
            return 0
        # Clear stale state before initializing a potentially slow application.
        write_state(state_path, {"data_dir": str(data_dir), "status": "starting"})
        server = bind_server(data_dir, args.port, create_server)
        url = "http://127.0.0.1:" + str(server.server_port) + "/#workspace"
        write_state(state_path, {"data_dir": str(data_dir), "port": server.server_port,
                                "version": __version__, "pid": os.getpid(),
                                "instance_digest": hashlib.sha256(server.app.token.encode("utf-8")).hexdigest()})
        print("协证卫士 " + __version__ + " 已启动：" + url, flush=True)
        if server.server_port != args.port:
            print("默认端口已占用，已自动使用端口 " + str(server.server_port) + "。", flush=True)
        print("请保留此窗口。按 Ctrl+C 停止服务；重复双击只会重新打开当前实例。", flush=True)
        if not args.no_browser:
            open_workspace(url)
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n正在停止协证卫士。", flush=True)
    except Exception as error:
        print("启动失败：" + str(error), file=sys.stderr, flush=True)
        print("请先完整解压到可写目录（例如桌面），不要直接在压缩包内运行。", file=sys.stderr, flush=True)
        return 1
    finally:
        if server is not None:
            server.server_close()
        if lock is not None and lock.stream is not None:
            if state_path is not None:
                try:
                    state_path.unlink(missing_ok=True)
                except OSError:
                    pass
            lock.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
