"""Deterministic synthetic ICS SOC day: noisy benign alerts plus one attack chain.

Used by the alert-workbench demo and by scripts/evaluate_soc.py. Addresses are
RFC 5737 documentation ranges. Labels exist only for evaluation and are never
stored with demo alerts. This is not production telemetry.
"""
from datetime import datetime, timedelta, timezone
import random

DAY = datetime(2026, 11, 4, 0, 0, tzinfo=timezone.utc)

ASSETS = [
    {"alias": "hmi", "name": "HMI-1", "kind": "workstation", "addresses": ["192.0.2.110"], "zone": "控制区", "criticality": "high", "protocols": ["modbus_tcp"], "authorized": ["plc1", "plc2", "plc3"]},
    {"alias": "eng", "name": "工程站-1", "kind": "workstation", "addresses": ["192.0.2.111"], "zone": "运维区", "criticality": "high", "protocols": ["modbus_tcp"], "authorized": ["plc1"]},
    {"alias": "hist", "name": "历史库", "kind": "server", "addresses": ["192.0.2.130"], "zone": "控制区", "criticality": "medium", "protocols": ["modbus_tcp"], "authorized": ["plc1", "plc2", "plc3"]},
    {"alias": "scan", "name": "授权漏洞扫描器", "kind": "sensor", "addresses": ["192.0.2.150"], "zone": "安全区", "criticality": "low", "protocols": [], "authorized": ["plc1", "plc2", "plc3", "jump"]},
    {"alias": "jump", "name": "跳板机", "kind": "server", "addresses": ["192.0.2.140"], "zone": "DMZ", "criticality": "medium", "protocols": [], "authorized": ["eng"]},
    {"alias": "plc1", "name": "PLC-1", "kind": "controller", "addresses": ["192.0.2.121"], "zone": "现场设备区", "criticality": "high", "protocols": ["modbus_tcp"], "authorized": []},
    {"alias": "plc2", "name": "PLC-2", "kind": "controller", "addresses": ["192.0.2.122"], "zone": "现场设备区", "criticality": "high", "protocols": ["modbus_tcp"], "authorized": []},
    {"alias": "plc3", "name": "PLC-3", "kind": "controller", "addresses": ["192.0.2.123"], "zone": "现场设备区", "criticality": "high", "protocols": ["modbus_tcp"], "authorized": []},
]
IP = {row["alias"]: row["addresses"][0] for row in ASSETS}
ATTACKER = "203.0.113.66"

INTEL_REPORT = """【情报通告】ShadowPLC 行动针对水处理工控网络
近期观察到攻击组织 GreyMarsh 利用 CVE-2026-12345 入侵边界跳板机。初始访问阶段从 203.0.113[.]66
对远程登录服务进行暴力破解（T1110），随后横向移动到工程站，并向现场 PLC 下发未授权的
Modbus 写多个寄存器命令（T0855）。回连域名为 hxxp://update-check[.]example/beacon，
投放的载荷 sha256 为 9f2c4e1b7a6d3c8e5f0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6a。
附件 update.exe 仅作为文件名出现。版本号 v2.4.1 不是地址。"""


def _alert(rng, ident, when, src, dst, title, severity, *, protocol=None, function=None, description=""):
    alert = {"id": "%016x" % (rng.getrandbits(64)), "external_id": ident, "producer": "模拟 SIEM",
             "title": title, "severity": severity, "observed_at": when.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
             "description": description, "src_ip": src, "dst_ip": dst, "protocol": protocol,
             "modbus": {"function_code": function, "unit_id": 1} if function else None,
             "references": {"analysis_id": None, "record_ids": [], "traffic_analysis_id": None, "flow_ids": []}}
    return alert


def generate(seed=0, noise_scale=1.0, hard=False):
    """Return (assets, alerts, labels) where labels maps alert id -> 0/1.

    ``hard`` adds variation and hard negatives: the attacker address is outside
    the intel report half of the time, the recon hop may be skipped, attack
    severities are random, an unregistered contractor laptop performs a benign
    write, and operators run a benign multi-hop maintenance chain.
    """
    rng = random.Random(seed * 7919 + (1 if hard else 0))
    alerts, labels, counter = [], {}, [0]

    def add(when, src, dst, title, severity, label, **kw):
        counter[0] += 1
        row = _alert(rng, "sim-%d-%04d" % (seed, counter[0]), when, src, dst, title, severity, **kw)
        alerts.append(row)
        labels[row["id"]] = label

    # Benign: noisy IDS rule fires on routine polling every few minutes.
    for minute in range(0, 24 * 60, max(3, int(9 / noise_scale))):
        when = DAY + timedelta(minutes=minute, seconds=rng.randint(0, 50))
        src = rng.choice(["hmi", "hist"])
        dst = rng.choice(["plc1", "plc2", "plc3"])
        add(when, IP[src], IP[dst], "Modbus 读保持寄存器（策略告警）", rng.choice(["low", "medium"]), 0,
            protocol="modbus_tcp", function=3)
    # Benign: authorized maintenance writes inside the change window.
    for minute in range(10 * 60, 10 * 60 + 40, 8):
        add(DAY + timedelta(minutes=minute), IP["eng"], IP["plc1"], "Modbus 写单个寄存器", "medium", 0,
            protocol="modbus_tcp", function=6)
    # Benign but loud: scheduled vulnerability scan by an authorized scanner.
    for index, target in enumerate(["plc1", "plc2", "plc3", "jump"]):
        add(DAY + timedelta(hours=2, minutes=index), IP["scan"], IP[target], "端口扫描 / 服务探测", "high", 0,
            description="network scan discovery")
    # Benign: HMI admin login burst from operators.
    for index in range(3):
        add(DAY + timedelta(hours=8, minutes=index * 2), IP["hmi"], IP["jump"], "多次登录失败", "high", 0,
            description="failed password burst")

    if hard:
        contractor = "192.0.2.160"
        when = DAY + timedelta(hours=rng.randint(9, 11), minutes=rng.randint(0, 50))
        for index in range(2):
            add(when + timedelta(minutes=index), contractor, IP["plc1"], "Modbus 写单个寄存器", "medium", 0,
                protocol="modbus_tcp", function=6)
        maintenance = DAY + timedelta(hours=7, minutes=rng.randint(30, 50))
        add(maintenance, IP["hmi"], IP["jump"], "运维远程登录跳板机", "medium", 0, description="remote service ssh")
        add(maintenance + timedelta(minutes=12), IP["jump"], IP["eng"], "跳板机远程登录工程站", "medium", 0,
            description="remote service ssh")

    # Attack chain (label 1), start time varies with the seed.
    start = DAY + timedelta(hours=rng.randint(13, 19), minutes=rng.randint(0, 50))
    attacker = ATTACKER if not hard or rng.random() < 0.5 else "203.0.113.%d" % rng.randint(70, 99)
    severity = (lambda default: rng.choice(["low", "medium", "high"])) if hard else (lambda default: default)
    for index in range(4):
        add(start + timedelta(minutes=index), attacker, IP["jump"], "SSH 暴力破解", severity("high"), 1,
            description="brute force failed password")
    add(start + timedelta(minutes=9), attacker, IP["jump"], "可疑外联心跳", severity("medium"), 1,
        description="c2 beacon")
    add(start + timedelta(minutes=20), IP["jump"], IP["eng"], "跳板机远程登录工程站", severity("medium"), 1,
        description="remote service ssh")
    if not hard or rng.random() < 0.7:
        add(start + timedelta(minutes=31), IP["jump"], IP["plc3"], "Modbus 读保持寄存器", severity("low"), 1,
            protocol="modbus_tcp", function=3)
    for index in range(2):
        add(start + timedelta(minutes=38 + index), IP["eng"], IP["plc2"], "Modbus 写多个寄存器", severity("medium"), 1,
            protocol="modbus_tcp", function=16)
    alerts.sort(key=lambda row: row["observed_at"])
    return [dict(row) for row in ASSETS], alerts, labels


def store_assets(rng_ids):
    """Asset records in workbench format; rng_ids maps alias -> 16-hex id."""
    result = []
    for row in ASSETS:
        result.append({"id": rng_ids[row["alias"]], "name": row["name"], "kind": row["kind"],
                       "addresses": list(row["addresses"]), "zone": row["zone"],
                       "criticality": row["criticality"], "protocols": list(row["protocols"]),
                       "authorized_peers": [rng_ids[a] for a in row["authorized"]], "note": "合成演示资产"})
    return result


# Hand-labeled intelligence snippets for indicator extraction scoring.
INTEL_CORPUS = [
    (INTEL_REPORT, {("ipv4", "203.0.113.66"), ("cve", "CVE-2026-12345"), ("attack_technique", "T1110"),
                    ("attack_technique", "T0855"), ("url", "http://update-check.example/beacon"),
                    ("sha256", "9f2c4e1b7a6d3c8e5f0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6a")}),
    ("C2 servers: 198.51.100.7 and 198.51.100.8; dropper md5 5d41402abc4b2a76b9719d911017c592. Technique T1071.001.",
     {("ipv4", "198.51.100.7"), ("ipv4", "198.51.100.8"), ("md5", "5d41402abc4b2a76b9719d911017c592"),
      ("attack_technique", "T1071.001")}),
    ("攻击者注册了 login-secure[.]example 与 cdn-sync[.]example，用于钓鱼。样本 invoice.pdf 和 run.ps1 均为文件名。",
     {("domain", "login-secure.example"), ("domain", "cdn-sync.example")}),
    ("Exploit for CVE-2025-0001 observed; scanning from 192.0.2.200 (documentation range). SHA1 2fd4e1c67a2d28fced849ee1bb76e7391b93eb12.",
     {("cve", "CVE-2025-0001"), ("ipv4", "192.0.2.200"), ("sha1", "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12")}),
    ("通告未包含任何技术指标，只描述了加强口令管理与网络分段的建议。", set()),
    ("Beacon to hxxps://telemetry-upd[.]example/api and fallback 203.0.113.9; technique T0836 modify parameter.",
     {("url", "https://telemetry-upd.example/api"), ("ipv4", "203.0.113.9"), ("attack_technique", "T0836")}),
]
