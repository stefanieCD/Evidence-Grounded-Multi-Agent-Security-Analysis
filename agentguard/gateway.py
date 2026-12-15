"""Project upstream Suricata EVE alerts from a sealed traffic window.

A sensor alert may itself create an aggregate in the traffic parser. Only an
independent EVE flow record with a matching connection and time span counts as
session evidence. The original alert and its first set of references are frozen.
"""
from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import json

from .security import digest
from .sources import SourceError
from .traffic_engine import _structured_row, _iso, _time

SEVERITIES = {1: "high", 2: "medium", 3: "low", 4: "informational"}


def _connection(event, row):
    """A flow id can be reused. Match within one source, both endpoints and time."""
    fid = event.get("flow_id")
    if (type(fid) not in (str, int) or not str(fid).strip() or len(str(fid)) > 100
            or (type(fid) is int and fid < 1) or str(fid) == "0"):
        return None
    if row["protocol"] not in ("TCP", "UDP") or not row["src_port"] or not row["dst_port"]:
        return None
    endpoints = tuple(sorted(((row["src_ip"], row["src_port"]), (row["dst_ip"], row["dst_port"]))))
    return fid, row["protocol"], endpoints


def project(analysis, raw):
    if analysis["format"] != "suricata_eve":
        raise SourceError("网关告警接入只支持已封存的 Suricata EVE 分析")
    if analysis["raw_sha256"] != hashlib.sha256(raw).hexdigest():
        raise SourceError("网关证据摘要与封存记录不一致", 409)
    feed = analysis["feed_id"]
    scope = "demo-suricata-eve" if analysis["source"].get("kind") == "gateway_demo" else feed or analysis["raw_sha256"]
    producer = "Suricata EVE · " + scope[:12]
    flows = {line: flow["id"] for flow in analysis["result"]["flows"] for line in flow["source_records"]}
    alerts = []
    witnesses = defaultdict(list)
    unavailable = 0
    for index, line in enumerate(raw.splitlines(), 1):
        if index not in flows:
            continue
        event = json.loads(line)
        kind = event["event_type"]
        if kind not in ("alert", "flow"):
            continue
        row, _ = _structured_row(event, "suricata_eve")
        connection = _connection(event, row)
        if kind == "flow":
            if connection is not None:
                witnesses[connection].append((index, row["start"], row["end"]))
            continue
        if not isinstance(event.get("alert"), dict) or not row["alert"]["signature_id"]:
            unavailable += 1
            continue
        alerts.append((index, event, row, connection))

    projected = []
    for index, event, row, connection in alerts:
        detail = row["alert"]
        try:
            original = digest(event)
        except (ValueError, UnicodeError, RecursionError):
            unavailable += 1
            continue
        match = next((line for line, start, end in witnesses.get(connection, ())
                      if start <= row["start"] <= end and flows[line] == flows[index]), None)
        evidence = {"analysis_id": analysis["id"], "raw_sha256": analysis["raw_sha256"],
                    "alert_line": index, "flow_line": match, "flow_id": flows[index] if match else None}
        origin = {"feed_id": feed, "event_sha256": original, "signature_id": detail["signature_id"],
                  "sensor_severity": detail["sensor_severity"], **evidence}
        alert = {
            "external_id": "eve-" + digest([scope, original]),
            "producer": producer,
            "title": detail["signature"].strip() or "Suricata 规则命中",
            "severity": SEVERITIES.get(detail["sensor_severity"], "medium"),
            "observed_at": datetime.fromtimestamp(_time(event["timestamp"]), timezone.utc).isoformat(
                timespec="milliseconds").replace("+00:00", "Z"),
            "src_ip": row["src_ip"], "dst_ip": row["dst_ip"],
            "description": "规则 %d · %s" % (detail["signature_id"], detail["category"] or "未提供类别"),
        }
        if row["protocol"] == "TCP" and "MODBUS" in row["applications"]:
            alert["protocol"] = "modbus_tcp"
        if match:
            alert["references"] = {"traffic_analysis_id": analysis["id"], "flow_ids": [flows[index]]}
        projected.append((alert, origin))
    coverage = analysis["result"]["coverage"]
    return projected, {"unusable_alerts": unavailable, "malformed_records": coverage["malformed_records"],
                       "skipped_records": coverage["skipped_records"], "truncated": coverage["truncated"]}


def current_evidence(alert):
    """Keep the input fingerprint stable when an independent session arrives."""
    return alert.get("supplement") or alert.get("gateway")


def verified_window(traffic, alert):
    """Re-read the sealed rows. A parser flow may aggregate several connections."""
    evidence = current_evidence(alert)
    if not evidence:
        raise SourceError("告警没有网关来源", 409)
    parent = traffic.get(evidence["analysis_id"], validate_raw=True)
    raw = traffic.raw(parent)
    candidates, _ = project(parent, raw)
    if not any(origin == evidence and all(alert.get(k) == v for k, v in data.items()
                                         if k != "references")
               for data, origin in candidates):
        raise SourceError("封存窗口与告警的事件、会话或来源不一致", 409)
    return parent, raw.splitlines()


def traffic_view(traffic, alert):
    """Keep counters scoped to the independent EVE flow row, with unknowns null."""
    origin = current_evidence(alert)
    result = {"agent": "traffic_agent", "status": "partial", "flows": [], "limitations": []}
    try:
        parent, lines = verified_window(traffic, alert)
    except (OSError, ValueError, KeyError, TypeError, IndexError):
        result.update(status="unavailable", limitations=["网关窗口或原始记录无法校验，请核对封存材料。"])
        return result
    if not origin["flow_line"]:
        result["limitations"].append("已收到上游告警，尚无可匹配的独立会话记录。")
        return result
    event = json.loads(lines[origin["flow_line"] - 1])
    row, _ = _structured_row(event, "suricata_eve")
    flow = {key: row[key] for key in ("src_ip", "src_port", "dst_ip", "dst_port", "protocol")}
    flow.update(id=origin["flow_id"], start_time=_iso(row["start"]), end_time=_iso(row["end"]),
                source_line=origin["flow_line"],
                bytes_to_server=row["b_forward"] if event["flow"].get("bytes_toserver") not in (None, "-") else None,
                bytes_to_client=row["b_reverse"] if event["flow"].get("bytes_toclient") not in (None, "-") else None)
    result.update(status="complete", traffic_analysis_id=parent["id"], flows=[flow], audit_valid=True)
    return result


def verified_selection(traffic, alert):
    """Pass only the original alert and one matching independent flow record."""
    evidence = current_evidence(alert)
    if not evidence or not evidence["flow_id"]:
        raise SourceError("请先等待有独立会话记录的网关告警", 409)
    parent, lines = verified_window(traffic, alert)
    indices = sorted([evidence["alert_line"], evidence["flow_line"]])
    selected = b"".join(lines[index - 1] + b"\n" for index in indices)
    source = {"kind": "alert_flow_selection", "alert_id": alert["id"],
              "parent_sha256": parent["raw_sha256"], "source_lines": indices,
              "parent_flow_id": evidence["flow_id"], "event_sha256": evidence["event_sha256"]}
    return traffic.ingest(selected, "suricata_eve", "alert-session.jsonl",
                          source=source, parent_id=parent["id"])


def demo_events():
    """Two reserved-address EVE records for a reproducible out-of-order demo."""
    base = {"src_ip": "203.0.113.41", "dest_ip": "203.0.113.42", "proto": "TCP",
            "src_port": 41000, "dest_port": 502, "flow_id": 47001, "app_proto": "modbus"}
    return [
        {**base, "timestamp": "2026-11-03T08:30:01.000000+0800", "event_type": "alert",
         "alert": {"signature_id": 900001, "signature": "模拟网关 · 工程站与控制器通信待复核",
                   "category": "合成演示", "severity": 1}},
        {**base, "timestamp": "2026-11-03T08:30:03.000000+0800", "event_type": "flow",
         "flow": {"start": "2026-11-03T08:30:00.000000+0800", "end": "2026-11-03T08:30:03.000000+0800",
                  "pkts_toserver": 3, "pkts_toclient": 2, "bytes_toserver": 192, "bytes_toclient": 104}},
    ]

