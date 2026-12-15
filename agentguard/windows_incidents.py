"""Reproducible incident work groups and read-only, relation-bound evidence lookup.

An incident here is an investigation work group, not a finding of compromise.
Only validated local Windows records participate; raw fields are never commands.
"""
from collections import Counter, defaultdict, deque
from datetime import datetime
import ipaddress
import re

from .security import digest
from . import windows_case


SCHEMA_VERSION = 1
MAX_WINDOW_SECONDS = 300
MAX_INCIDENT_RECORDS = 80
MAX_SEEDS = 3
MAX_SIGNALS = 12
MAX_RELATED = 12
KINDS = frozenset(("parent_process", "process_activity", "network_context", "account_context"))
_GUID = re.compile(r"[{}A-Za-z0-9-]{1,80}\Z")
_SID = re.compile(r"S-1-[0-9]+(?:-[0-9]+){1,15}\Z", re.IGNORECASE)
_ACCOUNT = re.compile(r"[A-Za-z0-9_.@\\-]{1,128}\Z")
_GENERIC_USERS = frozenset(("system", "local service", "network service", "anonymous logon",
                            "localsystem", "localservice", "networkservice", "-"))
# Microsoft Audit User Account Management target fields; never join by the
# operator/SubjectUserName shared across unrelated accounts.
_ACCOUNT_TARGET_EVENTS = frozenset((4720, 4722, 4724, 4738))
_GROUP_MEMBER_EVENTS = frozenset((4728, 4732, 4756))
_REASONS = {"process_guid": "同主机、同 ProcessGuid 的事件活动",
            "parent_process": "实际进程创建记录与子进程的 ParentProcessGuid 一致",
            "account_login": "同主机、同目标账号与同来源 IP 的登录事件",
            "account_sid": "同主机、同目标 SID 的账户生命周期或安全组加员事件",
            "account_resolved_target": "同主机、同域和目标账号的账户变更；原日志 TargetSid 为解析后的名称，不能作为数值 SID 证明"}


def _stamp(record):
    value = record.get("timestamp_iso")
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.timestamp() if parsed.utcoffset() is not None else None
    except (ValueError, OverflowError):
        return None


def relation_window(case):
    """Frozen context may widen lookup, while legacy incidents retain 300s."""
    context = case.get("context") if case.get("schema_version") == 2 else None
    if isinstance(context, dict):
        window = context.get("window_seconds")
        if type(window) is not int or not 1 <= window <= 3600:
            raise ValueError("冻结上下文的补证时间窗无效")
        return window
    return min(case["source"]["window_seconds"], MAX_WINDOW_SECONDS)


def _guid(value):
    if not isinstance(value, str) or not _GUID.fullmatch(value) or not value.strip("{}0-"):
        return None
    return value.casefold()


def _field_guid(fields, stem):
    return _guid(fields.get(stem + "Guid", fields.get(stem + "GUID")))


def _process_keys(record):
    if record.get("service") != "sysmon":
        return set()
    fields = record.get("fields", {})
    return {key for key in (_field_guid(fields, stem) for stem in ("Process", "SourceProcess", "TargetProcess")) if key}


def _group_process_keys(record):
    if record.get("service") == "sysmon" and record.get("fields", {}).get("EventID") in (8, 10):
        # A ubiquitous caller such as csrss.exe may access unrelated processes.
        # Attach the observation to its target, but never use it as a bridge
        # between the caller's and target's entire activity components.
        target = _field_guid(record["fields"], "TargetProcess")
        return {target} if target else set()
    return _process_keys(record)


def _account_keys(record):
    """Bounded target identities, never a shared service/subject user join."""
    if record.get("service") != "security":
        return set()
    fields, result = record.get("fields", {}), set()
    eid = fields.get("EventID")
    if eid in (4624, 4625):
        user, domain, address = fields.get("TargetUserName"), fields.get("TargetDomainName", ""), fields.get("IpAddress")
        if (isinstance(user, str) and _ACCOUNT.fullmatch(user) and not user.endswith("$")
                and user.rsplit("\\", 1)[-1].casefold() not in _GENERIC_USERS
                and isinstance(domain, str) and len(domain) <= 128):
            try:
                ip = ipaddress.ip_address(address) if isinstance(address, str) else None
                if ip is not None and not (ip.is_loopback or ip.is_unspecified or ip.is_multicast):
                    result.add(("account_login", (domain + "\\" + user).casefold(), str(ip)))
            except ValueError:
                pass
    sid = fields.get("TargetSid") if eid in _ACCOUNT_TARGET_EVENTS else fields.get("MemberSid")
    if eid in _ACCOUNT_TARGET_EVENTS | _GROUP_MEMBER_EVENTS and isinstance(sid, str) and _SID.fullmatch(sid):
        if sid.upper() not in ("S-1-5-18", "S-1-5-19", "S-1-5-20"):
            result.add(("account_sid", sid.upper()))
    elif eid in _ACCOUNT_TARGET_EVENTS:
        # Some exported XML resolves TargetSid to DOMAIN\\name. Require all
        # three original target fields to corroborate it, and label this as a
        # resolved-name relation, not fabricated SID equality or a detection.
        user, domain = fields.get("TargetUserName"), fields.get("TargetDomainName")
        if (isinstance(user, str) and _ACCOUNT.fullmatch(user) and "\\" not in user
                and not user.endswith("$") and user.casefold() not in _GENERIC_USERS
                and isinstance(domain, str) and _ACCOUNT.fullmatch(domain) and "\\" not in domain
                and domain not in ("-", ".") and isinstance(sid, str) and len(sid) <= 260
                and [part.casefold() for part in sid.split("\\") if part] == [domain.casefold(), user.casefold()]):
            result.add(("account_resolved_target", domain.casefold(), user.casefold(), sid.casefold()))
    return result


def _seed_ids(rows, scores):
    # A real child or network endpoint is a useful initial question anchor;
    # other records remain in the authorized pool for explicit supplementation.
    def rank(row):
        fields = row["fields"]
        return (-scores[row["id"]], fields.get("EventID") not in (3, 22),
                not bool(_field_guid(fields, "ParentProcess")), row["line"])
    ranked = sorted(rows, key=rank)
    seeds = []
    for row in ranked:
        category = (row["service"], row["fields"].get("EventID"))
        if not seeds or category not in {v["category"] for v in seeds}:
            seeds.append({"id": row["id"], "category": category})
        if len(seeds) == MAX_SEEDS:
            break
    chosen = [v["id"] for v in seeds]
    chosen.extend(row["id"] for row in ranked if row["id"] not in chosen)
    return chosen[:MAX_SEEDS]


def _pool_ids(rows, seed_ids, scores):
    """Preserve question anchors and direct context before filling byte budgets."""
    known = {row["id"]: row for row in rows}
    seeds = [known[ident] for ident in seed_ids]
    wanted_parents = {_field_guid(row["fields"], "ParentProcess") for row in seeds}
    seed_guids = set().union(*(_group_process_keys(row) for row in seeds))
    creations = [row for row in rows if row.get("service") == "sysmon" and row["fields"].get("EventID") == 1
                 and _field_guid(row["fields"], "Process") in wanted_parents | seed_guids]
    creations.sort(key=lambda r: (_field_guid(r["fields"], "Process") not in wanted_parents, r["line"]))
    order = list(seed_ids) + [r["id"] for r in creations]
    represented = set()
    for row in sorted(rows, key=lambda r: (not bool(_group_process_keys(r) & seed_guids), -scores[r["id"]], r["line"])):
        key = (tuple(sorted(_group_process_keys(row))), row["service"], row["fields"].get("EventID"))
        if key not in represented:
            order.append(row["id"])
            represented.add(key)
    order.extend(r["id"] for r in sorted(rows, key=lambda r: (-scores[r["id"]], r["line"])))
    return list(dict.fromkeys(order))


def aggregate_incidents(analysis, hayabusa_job=None):
    """Partition all parsed records, without bridging hosts or long timelines.

    Matching uses a bounded index (80 recent observations per relation key).
    Component span and size limits also apply to transitive relationships.
    Unparsed lines are reported explicitly rather than represented as records.
    """
    records, request, input_coverage = windows_case._validate_analysis(analysis)
    external, _, hay_coverage = windows_case._external(analysis, hayabusa_job)
    local, correlations, _, _ = windows_case._derive(records, request["window_seconds"], request["threshold"])
    window = min(request["window_seconds"], MAX_WINDOW_SECONDS)
    known = {r["id"]: r for r in records}
    stamps = {r["id"]: _stamp(r) for r in records}
    ordered = sorted(records, key=lambda r: (stamps[r["id"]] is None, stamps[r["id"]] or 0, r["line"]))
    parent = {r["id"]: r["id"] for r in records}
    members = {r["id"]: [r["id"]] for r in records}
    spans = {r["id"]: (stamps[r["id"]], stamps[r["id"]]) for r in records}
    reasons = {r["id"]: set() for r in records}
    index, creations = defaultdict(lambda: deque(maxlen=MAX_INCIDENT_RECORDS)), defaultdict(lambda: deque(maxlen=MAX_INCIDENT_RECORDS))
    blocked = Counter()

    def root(ident):
        while parent[ident] != ident:
            parent[ident] = parent[parent[ident]]
            ident = parent[ident]
        return ident

    def join(left, right, reason):
        a, b = root(left), root(right)
        if a == b:
            reasons[a].add(reason)
            return
        begin, end = min(spans[a][0], spans[b][0]), max(spans[a][1], spans[b][1])
        if end - begin > window:
            blocked["time_span"] += 1
            return
        if len(members[a]) + len(members[b]) > MAX_INCIDENT_RECORDS:
            blocked["record_limit"] += 1
            return
        # Stable root order also makes results independent of dictionary hashing.
        if a > b:
            a, b = b, a
        parent[b] = a
        members[a].extend(members.pop(b))
        spans[a] = (begin, end)
        reasons[a].update(reasons.pop(b))
        reasons[a].add(reason)

    for record in ordered:
        ident, stamp, host = record["id"], stamps[record["id"]], record["host"].casefold()
        if stamp is None:
            continue
        keys = [("process_guid", key) for key in sorted(_group_process_keys(record))] + sorted(_account_keys(record))
        for key in keys:
            bucket = index[(host, *key)]
            while bucket and stamp - stamps[bucket[0]] > window:
                bucket.popleft()
            seen_roots = set()
            for other in reversed(bucket):
                other_root = root(other)
                if other_root not in seen_roots:
                    join(ident, other, key[0])
                    seen_roots.add(other_root)
            bucket.append(ident)
        fields = record["fields"]
        if record.get("service") == "sysmon" and fields.get("EventID") == 1:
            own_guid = _field_guid(fields, "Process")
            if own_guid:
                creations[(host, own_guid)].append(ident)
    # A capture may place a parent's creation later in the file at an equal
    # timestamp. Resolve parent edges after indexing all actual creations.
    for record in ordered:
        stamp, fields = stamps[record["id"]], record["fields"]
        if stamp is None or record.get("service") != "sysmon" or fields.get("EventID") != 1:
            continue
        parent_guid = _field_guid(fields, "ParentProcess")
        if parent_guid:
            for other in reversed(creations[(record["host"].casefold(), parent_guid)]):
                if 0 <= stamp - stamps[other] <= window:
                    join(record["id"], other, "parent_process")
                    break

    signals, scores = [], Counter()
    for engine, rows in (("sigma", local), ("correlation", correlations)):
        for item in rows:
            signals.append({"engine": engine, "rule_id": item["rule_id"],
                            "title": item["title"], "severity": windows_case._level(item["severity"]),
                            "record_ids": list(item["evidence_ids"])})
    for row in external:
        signals.append({"engine": "hayabusa", "rule_id": row["raw"]["RuleID"], "title": row["raw"]["RuleTitle"],
                        "severity": windows_case._level(row["raw"]["Level"]), "record_ids": [row["record_id"]]})
    for signal in signals:
        for ident in signal["record_ids"]:
            scores[ident] = max(scores[ident], windows_case.LEVELS[signal["severity"]])
    by_group = defaultdict(list)
    for signal in signals:
        grouped = defaultdict(list)
        for ident in signal["record_ids"]:
            grouped[root(ident)].append(ident)
        for key, ids in grouped.items():
            by_group[key].append({**signal, "record_ids": ids, "complete": len(ids) == len(signal["record_ids"])})
    incidents = []
    for key, ids in members.items():
        rows = sorted((known[ident] for ident in ids), key=lambda r: r["line"])
        ids = [r["id"] for r in rows]
        signal_rows = sorted(by_group[key], key=lambda s: (-windows_case.LEVELS[s["severity"]], s["engine"], s["rule_id"], s["record_ids"]))
        severity = signal_rows[0]["severity"] if signal_rows else "informational"
        times = sorted((r for r in rows if stamps[r["id"]] is not None), key=lambda r: (stamps[r["id"]], r["line"]))
        seed_ids = _seed_ids(rows, scores)
        incidents.append({"id": "INC-" + digest({"version": 1, "analysis_id": analysis["id"], "window": window,
            "records": [{"id": r["id"], "sha256": r["sha256"]} for r in rows]})[:16],
            "title": rows[0]["host"] + (" · 关联事件核查" if len(rows) > 1 else " · 单事件核查"),
            "host": rows[0]["host"], "start_time": times[0]["timestamp_iso"] if times else None,
            "end_time": times[-1]["timestamp_iso"] if times else None,
            "record_ids": ids, "seed_record_ids": seed_ids, "pool_record_ids": _pool_ids(rows, seed_ids, scores), "record_count": len(rows),
            "severity": severity, "signals": signal_rows[:MAX_SIGNALS], "omitted_signal_count": max(0, len(signal_rows)-MAX_SIGNALS),
            "grouping_reasons": [_REASONS[r] for r in sorted(reasons[key])] or ["未找到满足主机、时间和实体条件的其他记录，保留单独核查"],
            "grouping_keys": sorted(reasons[key]), "missing_absolute_time": not bool(times),
            "window_seconds": window})
    incidents.sort(key=lambda item: (-windows_case.LEVELS[item["severity"]], -item["record_count"], item["start_time"] or "", item["id"]))
    return {"schema_version": SCHEMA_VERSION, "analysis_id": analysis["id"], "total_records": len(records),
            "incident_count": len(incidents), "incidents": incidents, "window_seconds": window,
            "max_incident_records": MAX_INCIDENT_RECORDS, "max_seed_records": MAX_SEEDS,
            "coverage": {**input_coverage, "assigned_records": len(records),
                         "missing_absolute_time_records": sum(stamp is None for stamp in stamps.values()),
                         "bounded_join_rejections": dict(blocked), "hayabusa": hay_coverage},
            "limitations": ["案件是确定性核查分组，不表示攻击成立；严重级别来自待核查规则线索。",
                "只聚合同一批次、同一主机、最多 %d 秒跨度和 80 条事件；超界关系会分组保留。" % window,
                "登录需目标账号与来源 IP 同时一致；账号创建和加组使用 SID，不按 SYSTEM、公共用户名或 PID 合并。",
                "跨进程访问或远程线程事件只并入被访问的目标进程，避免公共调用方把无关进程链连接为同案。",
                "无绝对时间的记录单独保留；未解析行不进入案件，并在 coverage 中列明。",
                "案件记录池不等于模型已读证据；模型输入仍受独立字节预算和补证授权限制。"]}


def select_related(case, request, *, available_ids=None):
    """Select additional E IDs from a validated immutable case, never new input.

    The host must grant returned IDs explicitly to the requesting task. This
    lookup does not modify a task's permissions or the case itself.
    """
    kind = request.get("kind") if isinstance(request, dict) else None

    def result(status, reason, evidence=(), omitted=0):
        return {"status": status, "evidence_ids": [e["id"] for e in evidence],
                "record_ids": [e["content"]["record_id"] for e in evidence],
                "relation": kind if isinstance(kind, str) and kind in KINDS else None,
                "reason": reason, "omitted_count": omitted}

    if (not isinstance(request, dict) or set(request) - {"kind", "anchor_ids", "existing_ids", "limit"}
            or not isinstance(kind, str) or kind not in KINDS):
        return result("denied", "补证仅接受固定关系类型和明确证据标识")
    anchors, existing, limit = request.get("anchor_ids"), request.get("existing_ids"), request.get("limit", MAX_RELATED)
    if (not isinstance(anchors, list) or not 1 <= len(anchors) <= 6
            or not isinstance(existing, list) or not 1 <= len(existing) <= MAX_INCIDENT_RECORDS
            or any(not isinstance(i, str) for i in anchors + existing)
            or len(set(anchors)) != len(anchors) or len(set(existing)) != len(existing)
            or not set(anchors).issubset(existing) or type(limit) is not int or not 1 <= limit <= MAX_RELATED):
        return result("denied", "补证锚点必须是当前范围内的 1—6 个不同标识，单次最多补充 12 条")
    if not windows_case.verify_case(case)["valid"]:
        return result("denied", "来源案例未通过完整证据与派生校验")
    known = {e["id"]: e for e in case["evidence"]}
    # A trusted ingestion checkpoint can limit a sealed pool to batches which
    # have actually arrived. This is not a model-controlled request argument.
    if available_ids is not None:
        if (not isinstance(available_ids, (set, frozenset))
                or not available_ids <= set(known) or not set(existing) <= available_ids):
            return result("denied", "补证批次可用范围无效或引用了尚未到达的记录")
    if not set(existing).issubset(known):
        return result("denied", "补证范围或锚点包含未知证据标识")
    anchor_rows = [known[ident]["content"] for ident in anchors]
    if len({r["host"].casefold() for r in anchor_rows}) != 1:
        return result("denied", "一次补证不能跨主机混合锚点")
    anchor_times = [_stamp(r) for r in anchor_rows]
    window = relation_window(case)
    if any(t is None for t in anchor_times):
        return result("not_found", "锚点缺少有效绝对时间，无法安全建立有界关联")
    if max(anchor_times) - min(anchor_times) > window:
        return result("denied", "锚点时间跨度超出补证窗口")
    host = anchor_rows[0]["host"].casefold()
    wanted = set()
    for row in anchor_rows:
        if kind == "parent_process" and row.get("service") == "sysmon":
            value = _field_guid(row["fields"], "ParentProcess")
            if value:
                wanted.add(value)
        elif kind in ("process_activity", "network_context"):
            wanted.update(_process_keys(row))
        elif kind == "account_context":
            wanted.update(_account_keys(row))
    if not wanted:
        return result("not_found", "锚点没有该关系需要的有效字段，未按 PID、用户名或主机猜测")
    matches = []
    for item in case["evidence"]:
        if available_ids is not None and item["id"] not in available_ids:
            continue
        row = item["content"]
        stamp = _stamp(row)
        if (item["id"] in existing or row["host"].casefold() != host or stamp is None
                or max(max(anchor_times), stamp)-min(min(anchor_times), stamp) > window):
            continue
        fields = row["fields"]
        if kind == "parent_process":
            valid = (row.get("service") == "sysmon" and fields.get("EventID") == 1
                     and _field_guid(fields, "Process") in wanted
                     and any(_field_guid(a["fields"], "ParentProcess") == _field_guid(fields, "Process")
                             and stamp <= _stamp(a) for a in anchor_rows))
        elif kind == "network_context":
            valid = row.get("service") == "sysmon" and fields.get("EventID") in (3, 22) and bool(_process_keys(row) & wanted)
        elif kind == "process_activity":
            valid = bool(_process_keys(row) & wanted)
        else:
            valid = bool(_account_keys(row) & wanted)
        if valid:
            matches.append(item)
    matches.sort(key=lambda e: (min(abs(_stamp(e["content"])-t) for t in anchor_times),
                                e["content"]["fields"].get("EventID") != 1, e["content"]["line"]))
    selected = matches[:limit]
    return result("found" if selected else "not_found",
                  "从已校验案件池找到同主机、有界时间及明确关系的新增原始事件" if selected
                  else "当前案件池未找到符合关系条件的新增原始事件；不能据此认定该事件不存在",
                  selected, max(0, len(matches)-len(selected)))


def build_relation_witness(case, kind, anchor_ids, evidence_ids, disclosed_ids):
    """Explain exact relationships using already disclosed original records.

    This is a derived witness, never a new observation or an authorization.
    In particular a child's ParentProcessGuid matches the parent's ProcessGuid;
    the parent's own ParentProcessGuid describes a different generation.
    """
    if not isinstance(kind, str) or kind not in KINDS:
        raise ValueError("关系见证类型无效")
    for ids, minimum, maximum in ((anchor_ids, 1, 6), (evidence_ids, 0, MAX_INCIDENT_RECORDS),
                                  (disclosed_ids, 1, MAX_INCIDENT_RECORDS)):
        if (not isinstance(ids, list) or not minimum <= len(ids) <= maximum
                or any(not isinstance(i, str) for i in ids) or len(set(ids)) != len(ids)):
            raise ValueError("关系见证需要有界且唯一的证据标识")
    if not windows_case.verify_case(case)["valid"]:
        raise ValueError("关系见证来源未通过原始证据校验")
    known = {e["id"]: e["content"] for e in case["evidence"]}
    if (not set(disclosed_ids) <= set(known)
            or not set(anchor_ids + evidence_ids) <= set(disclosed_ids)):
        raise ValueError("关系见证不能读取尚未披露的证据")
    window = relation_window(case)

    def pointer(ident, field, value):
        return {"evidence_id": ident, "field": field, "value": value}

    def equal(left_id, left_field, right_id, right_field, normalized=False):
        def field_value(ident, field):
            return known[ident]["fields"].get(field[7:], "") if field.startswith("fields.") else known[ident].get(field)
        return {"left": pointer(left_id, left_field, field_value(left_id, left_field)),
                "operator": "case_insensitive_equal" if normalized else "equal",
                "right": pointer(right_id, right_field, field_value(right_id, right_field))}

    def guid_field(row, stem):
        return "fields." + (stem + "Guid" if stem + "Guid" in row["fields"] else stem + "GUID")

    def guid_fields(row):
        return [(stem, _field_guid(row["fields"], stem)) for stem in ("Process", "SourceProcess", "TargetProcess")
                if _field_guid(row["fields"], stem)] if row.get("service") == "sysmon" else []

    matches = []
    for anchor_id in sorted(anchor_ids):
        anchor = known[anchor_id]
        for evidence_id in sorted(evidence_ids):
            row = known[evidence_id]
            anchor_time, evidence_time = _stamp(anchor), _stamp(row)
            if (anchor_id == evidence_id or anchor_time is None or evidence_time is None
                    or anchor["host"].casefold() != row["host"].casefold()
                    or abs(anchor_time-evidence_time) > window):
                continue
            checks, explanation = [], ""
            if kind == "parent_process":
                if (anchor.get("service") != "sysmon" or row.get("service") != "sysmon"
                        or row["fields"].get("EventID") != 1 or evidence_time > anchor_time
                        or not _field_guid(anchor["fields"], "ParentProcess")
                        or _field_guid(anchor["fields"], "ParentProcess") != _field_guid(row["fields"], "Process")):
                    continue
                checks.append(equal(anchor_id, guid_field(anchor, "ParentProcess"),
                                    evidence_id, guid_field(row, "Process"), True))
                explanation = "子事件的 ParentProcessGuid 等于父进程创建事件的 ProcessGuid；父事件自身的 ParentProcessGuid 指向上一代，不是本次匹配目标。"
            elif kind in ("process_activity", "network_context"):
                if kind == "network_context" and (row.get("service") != "sysmon" or row["fields"].get("EventID") not in (3, 22)):
                    continue
                pair = next(((left, right) for left, left_value in guid_fields(anchor)
                             for right, right_value in guid_fields(row) if left_value == right_value), None)
                if pair is None:
                    continue
                checks.append(equal(anchor_id, guid_field(anchor, pair[0]), evidence_id, guid_field(row, pair[1]), True))
                explanation = "同主机和时间窗内的两个事件显式引用同一 ProcessGuid；这不表示已覆盖进程完整生命周期。"
            else:
                common = sorted(_account_keys(anchor) & _account_keys(row))
                if not common:
                    continue
                if common[0][0] == "account_sid":
                    af = "TargetSid" if anchor["fields"].get("EventID") in _ACCOUNT_TARGET_EVENTS else "MemberSid"
                    ef = "TargetSid" if row["fields"].get("EventID") in _ACCOUNT_TARGET_EVENTS else "MemberSid"
                    checks.append(equal(anchor_id, "fields."+af, evidence_id, "fields."+ef, True))
                    explanation = "账户生命周期或安全组成员事件引用相同目标 SID；显示名称不替代 SID，也不证明操作恶意或该安全组拥有管理员权限。"
                elif common[0][0] == "account_resolved_target":
                    checks.extend(equal(anchor_id, "fields."+field, evidence_id, "fields."+field, True)
                                  for field in ("TargetDomainName", "TargetUserName", "TargetSid"))
                    explanation = "账户管理日志的目标域、账号与解析后的 TargetSid 名称一致；原日志没有数值 SID，本关系仅供同窗补证，不证明账号唯一性或操作恶意。"
                else:
                    checks.extend(equal(anchor_id, "fields."+field, evidence_id, "fields."+field,
                                        field != "IpAddress") for field in ("TargetDomainName", "TargetUserName", "IpAddress"))
                    checks[-1]["operator"] = "ip_address_equal"
                    explanation = "同主机、同目标账号和来源 IP 的登录事件；该关系不判断登录是否合法。"
            checks.append(equal(anchor_id, "host", evidence_id, "host", True))
            delta = datetime.fromisoformat(anchor["timestamp_iso"]) - datetime.fromisoformat(row["timestamp_iso"])
            checks.append({"left": pointer(evidence_id, "timestamp_iso", row["timestamp_iso"]),
                           "operator": "at_or_before_within_window" if kind == "parent_process" else "within_window",
                           "right": pointer(anchor_id, "timestamp_iso", anchor["timestamp_iso"]),
                           "window_seconds": window})
            matches.append({"anchor_id": anchor_id, "evidence_id": evidence_id,
                "record_ids": [anchor["record_id"], row["record_id"]], "checks": checks,
                "elapsed_ms": round(delta.total_seconds() * 1000, 6),
                "evidence_event_id": row["fields"].get("EventID"), "evidence_service": row.get("service"),
                "scope": explanation})
    return {"schema_version": 1, "kind": kind, "anchor_ids": list(anchor_ids),
            "evidence_ids": list(evidence_ids), "matches": matches[:24], "omitted_count": max(0, len(matches)-24),
            "scope": "仅复算已披露原文的字段关系，不新增证据、不授予读取权限、不认定恶意；时间差使用规范化到微秒的事件时间。"}
