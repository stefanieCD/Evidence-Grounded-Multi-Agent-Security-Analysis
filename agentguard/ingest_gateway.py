"""Optional TLS listener exposing only source-authenticated collector endpoints.

The administrative workbench always remains on loopback. No network listener is
enabled until an operator supplies a concrete bind address and peer allowlist.
"""
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import ssl
import subprocess
import threading
import time

from .sources import SourceError

ROUTE = re.compile(r"/api/sources/([a-f0-9]{16})/(ingest|heartbeat)\Z")


def literal_ip(value):
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError("接入网关地址必须为明确的 IPv4 地址") from None
    if address.version != 4 or address.is_unspecified or address.is_multicast:
        raise ValueError("接入网关仅支持明确的单播 IPv4 地址，不能绑定所有网卡")
    return str(address)


def prepare_certificate(directory, host):
    """Generate a short-lived self-signed server leaf; retain existing identity."""
    host = literal_ip(host)
    directory = Path(directory) / ("ingest-" + host.replace(".", "-"))
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    if directory.is_symlink():
        raise ValueError("证书目录不能为符号链接")
    cert, key = directory / "server-certificate.pem", directory / "server-key.pem"
    if cert.is_symlink() or key.is_symlink():
        raise ValueError("证书文件不能为符号链接")
    if cert.exists() != key.exists():
        raise ValueError("接入网关证书或私钥缺失；请先检查证书目录，不能静默更换信任身份")
    if not cert.exists():
        openssl = shutil.which("openssl")
        if not openssl:
            raise ValueError("生成 HTTPS 证书需要 OpenSSL，或通过 --ingest-cert/--ingest-key 提供证书")
        config = directory / "openssl.cnf"
        config.write_text("[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=server\n"
                          "[dn]\nCN=" + host + "\n[server]\nbasicConstraints=critical,CA:FALSE\n"
                          "extendedKeyUsage=serverAuth\nsubjectAltName=IP:" + host + "\n", encoding="ascii")
        os.chmod(config, 0o600)
        for path in (cert, key):
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.close(descriptor)
        try:
            subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256",
                            "-days", "90", "-config", str(config), "-keyout", str(key), "-out", str(cert)],
                           check=True, timeout=30, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        except (subprocess.SubprocessError, OSError):
            cert.unlink(missing_ok=True)
            key.unlink(missing_ok=True)
            raise ValueError("生成接入证书失败，未启动网关") from None
        finally:
            config.unlink(missing_ok=True)
    os.chmod(key, 0o600)
    return cert, key


def validate_certificate(cert, host):
    # CPython's certificate decoder reads locally without making a connection.
    # Fail closed if the supported runtime cannot inspect the supplied identity.
    try:
        decoded = ssl._ssl._test_decode_cert(str(cert))
        valid_from = ssl.cert_time_to_seconds(decoded["notBefore"])
        valid_until = ssl.cert_time_to_seconds(decoded["notAfter"])
        addresses = [str(ipaddress.ip_address(value)) for kind, value in decoded.get("subjectAltName", ()) if kind == "IP Address"]
    except (AttributeError, OSError, ValueError, KeyError, ssl.SSLError):
        raise ValueError("无法读取服务器证书身份；网关未启动") from None
    if not valid_from <= time.time() < valid_until:
        raise ValueError("服务器证书尚未生效或已过期；请更新证书并重新部署公开信任证书")
    if host not in addresses:
        raise ValueError("服务器证书 SAN 与绑定 IP 不匹配；网关未启动")


class GatewayHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    server_version = "AgentGuardIngest"
    sys_version = ""

    def setup(self):
        self.request.settimeout(15)
        if isinstance(self.request, ssl.SSLSocket):
            self.request.do_handshake()
        super().setup()

    def log_message(self, *args):
        pass

    def reply(self, status, value):
        body = json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def valid_request(self):
        hosts = self.headers.get_all("Host", [])
        if len(hosts) != 1 or hosts[0] != self.server.expected_host or self.headers.get("Origin"):
            self.reply(403, {"error": "请求来源不匹配"})
            return False
        return True

    def do_GET(self):
        if not self.valid_request():
            return
        if self.path != "/health":
            self.reply(404, {"error": "该网关仅提供采集接入接口"})
            return
        self.reply(200, {"status": "ok", "service": "agentguard-ingest", "administration": False})

    def do_POST(self):
        if not self.valid_request():
            return
        match = ROUTE.fullmatch(self.path)
        if not match:
            self.reply(404, {"error": "该网关仅提供采集接入接口"})
            return
        authorizations = self.headers.get_all("Authorization", [])
        token = authorizations[0][7:] if len(authorizations) == 1 and authorizations[0].startswith("Bearer ") else ""
        if not self.server.app.sources.authenticate(match[1], token):
            self.reply(403, {"error": "日志源令牌无效"})
            return
        types = self.headers.get_all("Content-Type", [])
        if len(types) != 1 or types[0].split(";", 1)[0].strip().lower() != "application/json":
            self.reply(415, {"error": "采集请求必须使用 application/json"})
            return
        sizes = self.headers.get_all("Content-Length", [])
        limit = 16384 if match[2] == "heartbeat" else 1024 * 1024
        if self.headers.get_all("Transfer-Encoding") or len(sizes) != 1 or not re.fullmatch(r"[0-9]{1,8}", sizes[0]):
            self.reply(400, {"error": "请求需要明确且唯一的长度"})
            return
        size = int(sizes[0])
        if not 1 <= size <= limit:
            self.reply(413, {"error": "请求大小超过限制"})
            return
        try:
            raw = self.rfile.read(size)
            if len(raw) != size:
                self.reply(400, {"error": "请求未完整接收"})
                return
            data = json.loads(raw.decode("utf-8"))
            method = self.server.app.sources.heartbeat if match[2] == "heartbeat" else self.server.app.sources.ingest
            self.reply(200, method(match[1], token, data))
        except SourceError as error:
            self.reply(error.status, {"error": str(error)[:300]})
        except (UnicodeError, ValueError, TypeError, RecursionError):
            self.reply(400, {"error": "采集请求格式无效"})
        except OSError:
            self.reply(503, {"error": "接收未完成，请保留原批次重试"})


class IngestGateway(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 16

    def __init__(self, app, host, port, allowed_client_ips, cert, key):
        host = literal_ip(host)
        peers = frozenset(literal_ip(value) for value in allowed_client_ips)
        if not peers:
            raise ValueError("接入网关必须指定 Windows 主机 IP 白名单")
        if type(port) is not int or not 0 <= port <= 65535:
            raise ValueError("接入网关端口无效")
        self.app, self.peers = app, peers
        self.slots = threading.BoundedSemaphore(16)
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.context.load_cert_chain(str(cert), str(key))
        validate_certificate(cert, host)
        pem = Path(cert).read_text(encoding="ascii")
        fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
        super().__init__((host, port), GatewayHandler)
        self.expected_host = host + (":" + str(self.server_port) if self.server_port != 443 else "")
        app.ingest_gateway_public = {"server_url": "https://" + self.expected_host,
            "certificate_pem": pem, "certificate_sha256": fingerprint,
            "listen_host": host, "port": self.server_port, "allowed_client_ips": sorted(peers), "enabled": True}
        self.worker = None

    def get_request(self):
        connection, peer = self.socket.accept()
        if peer[0] not in self.peers:
            connection.close()
            raise OSError("collector peer not allowed")
        try:
            connection.settimeout(15)
            return self.context.wrap_socket(connection, server_side=True, do_handshake_on_connect=False), peer
        except Exception:
            connection.close()
            raise

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):
        # Authentication failures and broken TLS peers must not leak payloads.
        pass

    def start(self):
        self.worker = threading.Thread(target=self.serve_forever, name="windows-ingest-tls", daemon=True)
        self.worker.start()

    def close(self):
        if self.worker:
            self.shutdown()
            self.worker.join(timeout=5)
        self.server_close()
        self.app.ingest_gateway_public["enabled"] = False
