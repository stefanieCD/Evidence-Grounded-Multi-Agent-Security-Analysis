"""Read Windows Event XML/JSON without invoking tools or interpreting commands.

Get-WinEvent/Sysmon fields are evidence, never executable instructions. Provider
and channel gate event-category mapping; a coincident event number is not enough.
"""
from collections import defaultdict, deque
from datetime import datetime, timezone
import hashlib
import json
import re
import xml.etree.ElementTree as ET

MAX_XML_BYTES = 1024 * 1024
SYSMON_CATEGORIES = {1: "process_creation", 3: "network_connection", 6: "driver_load", 7: "image_load",
                     8: "create_remote_thread", 10: "process_access", 11: "file_event", 12: "registry_event",
                     13: "registry_set", 14: "registry_event", 15: "file_event", 17: "pipe_created",
                     18: "pipe_created", 22: "dns_query", 23: "file_delete", 26: "file_delete"}
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def _local(tag):
    return tag.rsplit("}", 1)[-1]


def xml_events(text):
    """Preserve the original XML separately; normalize each complete Event."""
    if not isinstance(text, str) or len(text.encode("utf-8")) > MAX_XML_BYTES:
        raise ValueError("Windows XML 单次最多 1 MiB")
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)", text, re.IGNORECASE):
        raise ValueError("Windows XML 不允许 DTD 或实体声明")
    matches = list(re.finditer(r"<Event(?=[\s>])[^>]*>.*?</Event\s*>", text, re.DOTALL))
    if not matches or len(matches) > 10000:
        raise ValueError("没有找到有界的完整 Windows Event XML")
    remaining = re.sub(r"<Event(?=[\s>])[^>]*>.*?</Event\s*>", "", text, flags=re.DOTALL)
    remaining = re.sub(r"<\?xml[^>]*\?>|</?Events(?:\s[^>]*)?>", "", remaining).strip("\ufeff \r\n\t")
    if remaining:
        raise ValueError("事件 XML 外存在不支持或不完整内容；未静默截断")
    result, line_map = [], []
    for match in matches:
        raw = match.group()
        try:
            event = ET.fromstring(raw)
        except ET.ParseError:
            raise ValueError("Windows Event XML 解析失败") from None
        system = next((e for e in event if _local(e.tag) == "System"), None)
        if system is None:
            raise ValueError("Windows Event 缺少 System")
        values = {_local(e.tag): e for e in system}
        provider = values.get("Provider")
        stamp = values.get("TimeCreated")
        obj = {"EventID": values["EventID"].text if "EventID" in values else None,
               "Provider_Name": provider.get("Name", "") if provider is not None else "",
               "TimeCreated": stamp.get("SystemTime", "") if stamp is not None else "",
               "Computer": values["Computer"].text if "Computer" in values else "",
               "Channel": values["Channel"].text if "Channel" in values else "",
               "EventRecordID": values["EventRecordID"].text if "EventRecordID" in values else None,
               "EventData": {}}
        for container in event:
            if _local(container.tag) not in ("EventData", "UserData"):
                continue
            for item in container.iter():
                if item is container or len(item):
                    continue
                key = item.get("Name") or _local(item.tag)
                if key in obj["EventData"]:
                    raise ValueError("Windows 事件包含重复的数据字段")
                obj["EventData"][key] = item.text or ""
        result.append(obj)
        line_map.append({"event": len(result), "start_line": text.count("\n", 0, match.start()) + 1,
                         "end_line": text.count("\n", 0, match.end()) + 1,
                         "char_start": match.start(), "char_end": match.end(),
                         "sha256": hashlib.sha256(raw.encode()).hexdigest()})
    normalized = "\n".join(json.dumps(v, ensure_ascii=False, separators=(",", ":")) for v in result)
    return normalized, {"original_format": "windows_xml", "original_text": text,
                        "original_sha256": hashlib.sha256(text.encode()).hexdigest(),
                        "normalized_sha256": hashlib.sha256(normalized.encode()).hexdigest(),
                        "event_count": len(result), "line_map": line_map,
                        "scope": "原 XML 按 Event 保留并建立字符/行映射；JSONL 是解析视图，不替换原始来源。"}


def normalize(data):
    """Accept collector JSON or explicit Winlogbeat winlog.event_data JSON."""
    if not isinstance(data, dict):
        raise ValueError("Windows 事件必须是 JSON 对象")
    if "winlog" in data:
        winlog = data["winlog"]
        if not isinstance(winlog, dict):
            raise ValueError("winlog 必须为对象")
        data = {"EventID": winlog.get("event_id"), "Provider_Name": winlog.get("provider_name"),
                "Channel": winlog.get("channel"), "Computer": winlog.get("computer_name"),
                "TimeCreated": data.get("@timestamp"), "EventRecordID": winlog.get("record_id"),
                "EventData": winlog.get("event_data", {}), "Message": data.get("message", "")}
    fields = data.get("EventData", {})
    if not isinstance(fields, dict) or len(fields) > 100:
        raise ValueError("EventData 最多 100 个标量字段")
    fields = dict(fields)
    for key, value in fields.items():
        if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,79}", key):
            raise ValueError("EventData 字段名无效")
        if value is not None and (type(value) not in (str, int, bool) or (isinstance(value, str) and len(value) > 32768)):
            raise ValueError("EventData 字段需为长度受限的标量")
    eid = data.get("EventID")
    if isinstance(eid, str) and re.fullmatch(r"[0-9]{1,5}", eid):
        eid = int(eid)
    if type(eid) is not int or not 0 <= eid <= 65535:
        raise ValueError("EventID 应为 0—65535 的整数")
    provider, channel = data.get("Provider_Name"), data.get("Channel")
    host, stamp = data.get("Computer"), data.get("TimeCreated", "")
    if not isinstance(provider, str) or not 1 <= len(provider) <= 200 or not isinstance(channel, str) or not 1 <= len(channel) <= 200:
        raise ValueError("Windows 事件需显式 Provider_Name 与 Channel")
    if not isinstance(host, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,253}", host):
        raise ValueError("Windows 事件缺少有效 Computer 主机")
    if not isinstance(stamp, str):
        raise ValueError("TimeCreated 需为 ISO 时间文本")
    # Windows FILETIME typically has seven to nine fractional digits. Preserve the full
    # source value while use of microseconds explicitly drops only sub-microsecond digits.
    stamp = re.sub(r"(\.\d{6})\d{1,3}(?=Z|[+-]\d{2}:\d{2}$)", r"\1", stamp)
    fields.update({"EventID": eid, "Provider_Name": provider, "Channel": channel})
    record_id = data.get("EventRecordID")
    if record_id is not None:
        if isinstance(record_id, str) and record_id.isdecimal():
            record_id = int(record_id)
        if type(record_id) is not int or record_id < 0:
            raise ValueError("EventRecordID 无效")
        fields["EventRecordID"] = record_id
    service, category = "windows_event", ""
    if channel.casefold() == "security":
        service = "security"
    elif channel.casefold() == "microsoft-windows-sysmon/operational" and provider.casefold() == "microsoft-windows-sysmon":
        service, category = "sysmon", SYSMON_CATEGORIES.get(eid, "")
    elif channel.casefold() == "system":
        service = "system"
    message = data.get("Message", "")
    if not isinstance(message, str) or len(message) > 32768:
        raise ValueError("Message 需为不超过 32768 字符的文本")
    if not message:
        # Event IDs are stable templates; field values remain in raw evidence.
        message = f"{provider} EventID={eid} " + (str(fields.get("Image", "")) if service == "sysmon" else "")
    return {"product": "windows", "service": service, "category": category,
            "host": host, "timestamp": stamp, "message": message, "fields": fields, "kind": "event"}


def entities(records):
    processes, edges, omitted = {}, [], set()
    omitted_edges = 0

    def observe(r, guid, image="", creation=False):
        if not isinstance(guid, str) or not guid or len(guid) > 80 or guid.strip("{}0-") == "":
            return None
        key = (r["host"].casefold(), guid.casefold())
        if key not in processes:
            if len(processes) >= 500:
                omitted.add(key)
                return None
            processes[key] = {"id": "P-" + hashlib.sha256((key[0] + "|" + key[1]).encode()).hexdigest()[:16],
                              "host": r["host"], "process_guid": guid, "image": image,
                              "command_line": "", "user": "", "creation_observed": False,
                              "evidence_ids": [], "line_ids": []}
        node = processes[key]
        if r["id"] not in node["evidence_ids"]:
            node["evidence_ids"].append(r["id"])
            node["line_ids"].append(r["line"])
        if creation:
            node.update(creation_observed=True, image=image, command_line=r["fields"].get("CommandLine", ""),
                        user=r["fields"].get("User", ""))
        elif not node["image"]:
            node["image"] = image
        return node

    # First reserve nodes with actual creation records. Other records can refer
    # to already-running processes; never fabricate a creation event for them.
    for r in records:
        f = r["fields"]
        if r.get("service") == "sysmon" and f.get("EventID") == 1:
            observe(r, f.get("ProcessGuid"), f.get("Image", ""), True)
    for r in records:
        if r.get("service") != "sysmon":
            continue
        f, source, target, kind = r["fields"], None, None, None
        eid = f.get("EventID")
        process = observe(r, f.get("ProcessGuid"), f.get("Image", ""))
        if eid == 1 and process:
            parent = observe(r, f.get("ParentProcessGuid"), f.get("ParentImage", ""))
            if parent:
                source, target, kind = parent["id"], process["id"], "parent_process"
        elif eid == 10:
            caller = observe(r, f.get("SourceProcessGUID", f.get("SourceProcessGuid")), f.get("SourceImage", ""))
            accessed = observe(r, f.get("TargetProcessGUID", f.get("TargetProcessGuid")), f.get("TargetImage", ""))
            if caller and accessed:
                source, target, kind = caller["id"], accessed["id"], "process_access"
        elif process:
            source = process["id"]
            if eid == 3 and f.get("DestinationIp") and f.get("DestinationPort"):
                target, kind = str(f["DestinationIp"]) + ":" + str(f["DestinationPort"]), "network_connection"
            elif eid in (11, 23, 26):
                target, kind = f.get("TargetFilename"), "file_event"
            elif eid == 22:
                target, kind = f.get("QueryName"), "dns_query"
        if source and target and kind:
            if len(edges) < 1000:
                edges.append({"source": source, "target": target, "kind": kind, "evidence_ids": [r["id"]], "line_ids": [r["line"]]})
            else:
                omitted_edges += 1
    return {"processes": list(processes.values()), "edges": edges, "omitted_processes": len(omitted),
            "omitted_edges": omitted_edges,
            "scope": "按同主机 ProcessGuid 关联，不按 PID 猜测；creation_observed 标识是否实际观察到创建事件，关系不等于恶意。"}


def correlate(records, window_seconds, threshold):
    """Windows login sequences and account-to-group changes, local host scoped."""
    rows = [r for r in records if r.get("service") == "security" and r.get("timestamp_iso")]
    rows.sort(key=lambda r: (datetime.fromisoformat(r["timestamp_iso"]), r["line"]))
    failures, created, found, reported = defaultdict(deque), {}, [], set()
    omitted = invalid_sid = 0
    def add(rule, title, members, group, description):
        nonlocal omitted
        if len(found) >= 500:
            omitted += 1
            return
        found.append({"id": "WIN-" + str(len(found) + 1), "rule_id": rule, "title": title, "severity": "medium",
                      "source": "agentguard", "description": description, "group": group, "window_seconds": window_seconds,
                      "start": members[0]["timestamp_iso"], "end": members[-1]["timestamp_iso"],
                      "evidence_ids": [v["id"] for v in members], "line_ids": [v["line"] for v in members],
                      "match_count": len(members), "scope": "Windows 事件事实序列；按同主机、有效绝对时间关联，需人工核查。"})
    for r in rows:
        f, current = r["fields"], datetime.fromisoformat(r["timestamp_iso"])
        eid = f["EventID"]
        if eid in (4624, 4625) and isinstance(f.get("IpAddress"), str) and f["IpAddress"] not in ("", "-", "::1", "127.0.0.1"):
            import ipaddress
            try:
                address = str(ipaddress.ip_address(f["IpAddress"]))
            except ValueError:
                continue
            if not isinstance(f.get("TargetUserName"), str) or f["TargetUserName"] in ("", "-"):
                continue
            user = str(f.get("TargetDomainName", "")) + "\\" + str(f.get("TargetUserName", ""))
            key = (r["host"].casefold(), address, user.casefold())
            queue = failures[key]
            while queue and (current - datetime.fromisoformat(queue[0]["timestamp_iso"])).total_seconds() > window_seconds:
                queue.popleft()
            if not queue:
                reported.discard(("burst", key))
                reported.discard(("success", key))
            if eid == 4625:
                queue.append(r)
                if len(queue) >= threshold and ("burst", key) not in reported:
                    add("win_failed_logons", "Windows 账号登录失败聚集", list(queue), {"host": r["host"], "ip": address, "user": user}, "同主机、来源和账号在时间窗内多次登录失败；未推断登录失败原因。")
                    reported.add(("burst", key))
            elif len(queue) >= threshold and ("success", key) not in reported:
                add("win_fail_then_success", "Windows 多次登录失败后成功", list(queue) + [r], {"host": r["host"], "ip": address, "user": user}, "4625 失败与 4624 成功按账号、主机和来源关联；需结合合法用户行为核查。")
                reported.add(("success", key))
        sid = f.get("TargetSid") if eid == 4720 else f.get("MemberSid")
        if eid in (4720, 4728, 4732, 4756) and (not isinstance(sid, str) or not re.fullmatch(r"S-1-[0-9]+(?:-[0-9]+){1,15}", sid, re.IGNORECASE)):
            invalid_sid += 1
            continue
        if eid == 4720:
            created[(r["host"].casefold(), sid.upper())] = r
        elif eid in (4728, 4732, 4756):
            old = created.get((r["host"].casefold(), sid.upper()))
            if old and (current - datetime.fromisoformat(old["timestamp_iso"])).total_seconds() <= window_seconds:
                add("win_created_then_group_added", "新建账号随后加入安全组", [old, r], {"host": r["host"], "member_sid": f["MemberSid"], "group": f.get("TargetUserName", "")}, "账号创建与安全组加员按 SID 关联；安全组不一定具备管理员权限。")
    return found, {"eligible_security_records": len(rows), "omitted_correlations": omitted,
                   "account_events_without_valid_sid": invalid_sid,
                   "scope": "仅有效 SID 参与账号到安全组关联；显示名称不能替代 SID。"}
