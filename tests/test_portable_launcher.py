"""Launcher checks use temporary state and never invoke a model or install."""
import errno
import hashlib
import importlib.util
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("portable_launch", ROOT / "scripts/launch.py")
launch = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(launch)


class LauncherTests(unittest.TestCase):
    def test_bat_is_ascii_crlf_and_prioritizes_bundled_python(self):
        raw = (ROOT / "启动协证卫士.bat").read_bytes()
        raw.decode("ascii")
        self.assertNotIn(b"\n", raw.replace(b"\r\n", b""))
        self.assertIn(b'DisableDelayedExpansion', raw)
        self.assertLess(raw.index(b'if exist "runtime\\python\\python.exe"'), raw.index(b'py -3 -c'))
        self.assertIn(b'pushd "%~dp0"', raw)

    def test_lock_rejects_second_and_releases(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "lock"
            first, second = launch.InstanceLock(path), launch.InstanceLock(path)
            try:
                self.assertTrue(first.acquire())
                self.assertFalse(second.acquire())
                first.close()
                self.assertTrue(second.acquire())
            finally:
                first.close()
                second.close()

    def test_port_collision_uses_bound_fallback_skips_gateway(self):
        calls, instance = [], object()
        def factory(data_dir, port):
            calls.append(port)
            if port == 8765:
                raise OSError(errno.EADDRINUSE, "busy")
            return instance
        self.assertIs(instance, launch.bind_server(Path("state"), 8765, factory))
        self.assertEqual([8765, 8767], calls)

    def test_non_port_error_is_not_masked_by_fallback(self):
        factory = mock.Mock(side_effect=PermissionError(errno.EACCES, "denied"))
        with self.assertRaises(PermissionError):
            launch.bind_server(Path("state"), 8765, factory)
        self.assertEqual(1, factory.call_count)

    def test_another_service_or_state_never_opens_as_same_instance(self):
        with tempfile.TemporaryDirectory() as temporary:
            data = Path(temporary).resolve()
            state = data / "state.json"
            state.write_text(json.dumps({"data_dir": str(data), "port": 8765,
                                        "instance_digest": hashlib.sha256(b"correct").hexdigest()}))
            opener = mock.MagicMock()
            opener.open.return_value.__enter__.return_value.read.return_value = b'{"csrf_token":"different"}'
            with mock.patch.object(launch.urllib.request, "build_opener", return_value=opener):
                self.assertIsNone(launch.verified_existing_url(state, data, timeout=0))
            state.write_text(json.dumps({"data_dir": "elsewhere", "port": 8765}))
            self.assertIsNone(launch.verified_existing_url(state, data, timeout=0))

    def test_check_needs_no_server_and_handles_unicode_path(self):
        with tempfile.TemporaryDirectory(prefix="协证 空格 ") as temporary:
            result = subprocess.run([sys.executable, str(ROOT / "scripts/launch.py"),
                                     "--check", "--data-dir", temporary], cwd=temporary,
                                    capture_output=True, text=True, timeout=20)
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertEqual(0, json.loads(result.stdout)["model_calls"])
            self.assertEqual([], list(Path(temporary).iterdir()))

    def test_actual_start_duplicate_and_recovery_after_process_exit(self):
        with tempfile.TemporaryDirectory(prefix="协证 启动验收 ") as temporary:
            data_dir = Path(temporary) / "状态 空格"
            with socket.socket() as reservation:
                reservation.bind(("127.0.0.1", 0))
                port = reservation.getsockname()[1]
            command = [sys.executable, str(ROOT / "scripts/launch.py"), "--no-browser",
                       "--data-dir", str(data_dir), "--port", str(port)]
            first = subprocess.Popen(command, cwd=temporary, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            second = None
            try:
                self.wait_ready(first, port)
                state = json.loads((data_dir / ".launcher-state.json").read_text())
                self.assertEqual(port, state["port"])
                self.assertNotIn("csrf_token", state)
                duplicate = subprocess.run(command, cwd=temporary, capture_output=True, text=True, timeout=15)
                self.assertEqual(0, duplicate.returncode, duplicate.stderr)
                self.assertIn("已打开正在运行的同一实例", duplicate.stdout)
                self.assertIsNone(first.poll())
                first.terminate()
                first.wait(timeout=10)
                # OS lock survives neither process exit nor stale JSON; restarting works.
                second = subprocess.Popen(command, cwd=temporary, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
                self.wait_ready(second, port)
                new_state = json.loads((data_dir / ".launcher-state.json").read_text())
                self.assertNotEqual(state["instance_digest"], new_state["instance_digest"])
            finally:
                for process in (first, second):
                    if process is not None:
                        if process.poll() is None:
                            process.terminate()
                            process.wait(timeout=10)
                        process.stderr.close()

    def wait_ready(self, process, port):
        deadline = time.monotonic() + 15
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        while time.monotonic() < deadline:
            if process.poll() is not None:
                self.fail("Launcher exited: " + process.stderr.read().decode("utf-8", "replace"))
            try:
                with opener.open("http://127.0.0.1:" + str(port) + "/api/bootstrap", timeout=.5) as response:
                    self.assertEqual(200, response.status)
                    return
            except OSError:
                time.sleep(.1)
        self.fail("Launcher did not become ready")


if __name__ == "__main__":
    unittest.main()
