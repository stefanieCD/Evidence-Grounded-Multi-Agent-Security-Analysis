"""Alert aggregation, explainable priority, ATT&CK mapping and attack-path candidates.

Inputs are external alerts and manually registered assets. Everything here is a
ranking and investigation aid: a score orders analyst work, a technique mapping
names what to check, and a mitigation is a suggestion that needs human approval.
None of it confirms an intrusion or executes a response.
"""
from collections import defaultdict
from datetime import datetime
import hashlib
import math

WINDOW_SECONDS = 3600
CHAIN_GAP_SECONDS = 7200
LEARN_MIN_LABELS = 12
MAX_CANDIDATE_PATHS = 256
MAX_PATH_VISITS = 8192

SEVERITY_POINTS = {"critical": 30, "high": 22, "medium": 14, "low": 6, "informational": 2}
CRITICALITY_POINTS = {"high": 15, "medium": 8, "low": 3}
FACTOR_NAMES = ("severity", "target_criticality", "relation", "write_operation",
                "rarity", "intel_hit", "cross_zone", "burst", "chain")
FACTOR_LABELS = {
    "severity": "外部告警严重性",
    "target_criticality": "目标资产重要性",
    "relation": "访问关系未登记或身份未知",
    "write_operation": "工控写操作",
    "rarity": "历史上少见的访问组合",
    "intel_hit": "命中威胁情报指标",
    "cross_zone": "跨网络区域",
    "burst": "同一事件内多条告警",
    "chain": "处在多跳攻击路径上",
}

TECHNIQUES = {
    "T0855": ("ICS", "Unauthorized Command Message", "未授权命令消息"),
    "T0836": ("ICS", "Modify Parameter", "修改参数"),
    "T0861": ("ICS", "Point & Tag Identification", "点位与标签识别"),
    "T0801": ("ICS", "Monitor Process State", "监视过程状态"),
    "T0886": ("ICS", "Remote Services", "远程服务"),
    "T1110": ("Enterprise", "Brute Force", "暴力破解"),
    "T1078": ("Enterprise", "Valid Accounts", "有效账户"),
    "T1046": ("Enterprise", "Network Service Discovery", "网络服务发现"),
    "T1071": ("Enterprise", "Application Layer Protocol", "应用层协议通信"),
}
MITIGATIONS = {
    "M0807": "Network Allowlists：只放行资产表登记过的访问来源",
    "M0930": "Network Segmentation：控制区与现场设备区分段",
    "M0937": "Filter Network Traffic：在边界过滤非必要的 Modbus 写功能码",
    "M0802": "Communication Authenticity：为控制命令加认证或签名",
    "M0800": "Authorization Enforcement：控制器侧校验写操作授权",
    "M1032": "Multi-factor Authentication：为远程登录启用多因素认证",
    "M1036": "Account Use Policies：限制失败次数与锁定策略",
    "M1031": "Network Intrusion Prevention：在边界部署入侵防御规则",
}
TECHNIQUE_MITIGATIONS = {
    "T0855": ["M0807", "M0802", "M0937"],
    "T0836": ["M0800", "M0807"],
    "T0861": ["M0930", "M0807"],
    "T0801": ["M0930"],
    "T0886": ["M0807", "M0930"],
    "T1110": ["M1032", "M1036"],
    "T1078": ["M1032", "M1036"],
    "T1046": ["M0930", "M1031"],
    "T1071": ["M1031", "M0937"],
}
KEYWORD_TECHNIQUES = (
    (("brute", "暴力", "password spray", "多次失败", "failed password"), "T1110"),
    (("scan", "扫描", "discovery", "探测"), "T1046"),
    (("valid account", "root login", "异常登录", "成功登录"), "T1078"),
    (("c2", "beacon", "回连", "command and control"), "T1071"),
    (("remote service", "远程服务", "rdp", "ssh"), "T0886"),
)


def _ts(value):
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()
    except (TypeError, ValueError):
        return None


def map_techniques(alert):
    """Name ATT&CK techniques worth checking; candidates, never confirmations."""
    found = []
    modbus = alert.get("modbus") or {}
    code = modbus.get("function_code")
    if alert.get("protocol") == "modbus_tcp" and isinstance(code, int):
        if code in (5, 6, 15, 16):
            found += ["T0855", "T0836"]
        elif code in (1, 2, 3, 4):
            found += ["T0861", "T0801"]
    text = (str(alert.get("title", "")) + " " + str(alert.get("description", ""))).lower()
    for words, technique in KEYWORD_TECHNIQUES:
        if any(word in text for word in words):
            found.append(technique)
    return list(dict.fromkeys(found))


def _asset_index(assets):
    return {address: asset for asset in assets for address in asset.get("addresses", [])}


def _relation(source, target):
    if source and target:
        return "registered_authorized" if target["id"] in source.get("authorized_peers", []) else "not_registered"
    return "unknown"


def _source_scope(alert):
    """A reused address in two independent gateway windows is not an identity."""
    origin = alert.get("gateway")
    if origin:
        return ("eve", origin.get("feed_id") or origin["raw_sha256"])
    return ("upstream", None)


def aggregate(alerts, window_seconds=WINDOW_SECONDS):
    """Group complete endpoint pairs in one scope, with bounded consecutive gaps."""
    keyed = defaultdict(list)
    for alert in alerts:
        key = (alert.get("src_ip") or "?", alert.get("dst_ip") or "?", alert.get("protocol") or "generic")
        isolated = alert["id"] if "?" in key[:2] else None
        keyed[(_source_scope(alert), key, isolated)].append(alert)
    incidents = []
    for (_, key, _), rows in keyed.items():
        rows = sorted(rows, key=lambda row: (_ts(row.get("observed_at")) or 0, row["id"]))
        current, last = [], None
        for row in rows:
            stamp = _ts(row.get("observed_at")) or 0
            if current and stamp - last > window_seconds:
                incidents.append((key, current))
                current = []
            current.append(row)
            last = stamp
        if current:
            incidents.append((key, current))
    return incidents


def _combo(alert):
    return (_source_scope(alert), alert.get("src_ip"), alert.get("dst_ip"), alert.get("protocol"),
            (alert.get("modbus") or {}).get("function_code"),
            alert["id"] if not alert.get("src_ip") or not alert.get("dst_ip") else None)


def _history(alerts):
    stamps = defaultdict(list)
    for alert in alerts:
        stamps[_combo(alert)].append(_ts(alert.get("observed_at")) or 0)
    return stamps


def _prior_count(history, members):
    start = _ts(members[0].get("observed_at")) or 0
    return min(sum(1 for stamp in history.get(_combo(row), []) if stamp < start) for row in members)


def factor_vector(members, assets_by_ip, history, intel_values):
    first = members[0]
    source, target = assets_by_ip.get(first.get("src_ip")), assets_by_ip.get(first.get("dst_ip"))
    relation = _relation(source, target)
    severity = max(SEVERITY_POINTS.get(row.get("severity"), 0) for row in members)
    criticality = CRITICALITY_POINTS.get((target or {}).get("criticality"), 6)
    relation_points = {"not_registered": 15, "unknown": 10}.get(relation, 0)
    write = 12 if any((row.get("modbus") or {}).get("function_code") in (5, 6, 15, 16) for row in members) else 0
    prior = _prior_count(history, members)
    rarity = 10 if prior == 0 else 5 if prior <= 2 else 0
    hit = 15 if any(row.get(field) in intel_values for row in members for field in ("src_ip", "dst_ip")) else 0
    zones = (source or {}).get("zone"), (target or {}).get("zone")
    cross = 6 if all(zones) and zones[0] != zones[1] else 0
    burst = min(8, 2 * (len(members) - 1))
    return {"severity": severity, "target_criticality": criticality, "relation": relation_points,
            "write_operation": write, "rarity": rarity, "intel_hit": hit, "cross_zone": cross,
            "burst": burst, "chain": 0}, relation, source, target


def chains(groups, gap_seconds=CHAIN_GAP_SECONDS, *, coverage=None):
    """Link incident A -> B when A's destination is B's source and B starts within the gap.

    Returns paths with at least two hops, as index lists into ``groups``. A path
    is a candidate sequence of recorded alerts, not a proven attack progression.
    """
    spans = []
    for (src, dst, _), members in groups:
        spans.append((src, dst, _ts(members[0].get("observed_at")) or 0, _ts(members[-1].get("observed_at")) or 0))
    scopes = [_source_scope(members[0]) for _, members in groups]
    sources = defaultdict(list)
    for index, (src, dst, _, _) in enumerate(spans):
        if src not in ("?", None) and dst not in ("?", None):
            sources[(scopes[index], src)].append(index)
    following = defaultdict(list)
    for a, (src_a, dst_a, start_a, end_a) in enumerate(spans):
        if src_a in ("?", None):
            continue
        for b in sources.get((scopes[a], dst_a), ()):
            if a != b and start_a <= spans[b][2] <= end_a + gap_seconds:
                following[a].append(b)
    paths = []
    visited = set()
    visits = 0
    truncated = False

    def walk(path, seen):
        nonlocal visits, truncated
        if visits >= MAX_PATH_VISITS or len(paths) >= MAX_CANDIDATE_PATHS:
            truncated = True
            return
        visits += 1
        visited.add(path[-1])
        extended = False
        if len(path) < 6:
            for nxt in following.get(path[-1], ()):
                if nxt not in seen:
                    extended = True
                    walk(path + [nxt], seen | {nxt})
                    if truncated:
                        return
        if not extended and len(path) >= 2:
            paths.append(path)

    starts = set(following) - {b for values in following.values() for b in values}
    for start in sorted(starts) + sorted(set(following) - starts):
        if truncated:
            break
        if start not in visited:
            walk([start], {start})
    if coverage is not None:
        coverage.update(truncated=truncated, visited=visits, max_visits=MAX_PATH_VISITS,
                        max_paths=MAX_CANDIDATE_PATHS, max_hops=6)
    unique = []
    accepted_sets = []
    for path in sorted(paths, key=len, reverse=True):
        members = set(path)
        if not any(members <= other for other in accepted_sets):
            accepted_sets.append(members)
            unique.append(path)
    return unique


def _sigmoid(value):
    return 1 / (1 + math.exp(-max(-30, min(30, value))))


def learn_weights(samples, epochs=400, rate=0.05, l2=0.01):
    """Logistic regression over factor vectors from analyst-labeled incidents.

    Returns None below LEARN_MIN_LABELS or when only one class is present. The
    learned weights only reorder the queue; they never change a verdict.
    """
    labels = [label for _, label in samples]
    if len(samples) < LEARN_MIN_LABELS or len(set(labels)) < 2:
        return None
    scale = {name: max(1.0, max(vector[name] for vector, _ in samples)) for name in FACTOR_NAMES}
    weights = {name: 0.0 for name in FACTOR_NAMES}
    bias = 0.0
    for _ in range(epochs):
        grad = {name: 0.0 for name in FACTOR_NAMES}
        grad_bias = 0.0
        for vector, label in samples:
            z = bias + sum(weights[n] * vector[n] / scale[n] for n in FACTOR_NAMES)
            error = _sigmoid(z) - label
            for name in FACTOR_NAMES:
                grad[name] += error * vector[name] / scale[name]
            grad_bias += error
        count = len(samples)
        for name in FACTOR_NAMES:
            weights[name] -= rate * (grad[name] / count + l2 * weights[name])
        bias -= rate * grad_bias / count
    return {"weights": weights, "bias": bias, "scale": scale, "labels": len(samples)}


def _score(vector, model):
    if model is None:
        return min(100, sum(vector.values())), "rule_weights"
    z = model["bias"] + sum(model["weights"][n] * vector[n] / model["scale"][n] for n in FACTOR_NAMES)
    return round(_sigmoid(z) * 100), "learned_from_feedback"


def incident_key(key, members):
    return hashlib.sha256(("|".join(map(str, key)) + "|" + members[0]["id"]).encode()).hexdigest()[:16]


def triage(alerts, assets, intel_values=frozenset(), feedback=None, window_seconds=WINDOW_SECONDS):
    """Build ranked incidents. feedback maps incident key -> 1 (true) / 0 (false)."""
    assets_by_ip = _asset_index(assets)
    history = _history(alerts)
    groups = aggregate(alerts, window_seconds)
    built = []
    for key, members in groups:
        vector, relation, source, target = factor_vector(members, assets_by_ip, history, intel_values)
        built.append((key, members, vector, relation, source, target))
    path_coverage = {}
    paths = chains(groups, coverage=path_coverage)
    hops = {index for path in paths for index in path}
    for index in hops:
        built[index][2]["chain"] = 10
    feedback = feedback or {}
    samples = [(vector, feedback[incident_key(key, members)]) for key, members, vector, *_ in built
               if incident_key(key, members) in feedback]
    model = learn_weights(samples)
    incidents = []
    for key, members, vector, relation, source, target in built:
        score, method = _score(vector, model)
        techniques = list(dict.fromkeys(t for row in members for t in map_techniques(row)))
        mitigation_ids = list(dict.fromkeys(m for t in techniques for m in TECHNIQUE_MITIGATIONS.get(t, [])))
        identifier = incident_key(key, members)
        path = [{
            "observed_at": row.get("observed_at"),
            "from": (assets_by_ip.get(row.get("src_ip")) or {}).get("name") or row.get("src_ip") or "未知来源",
            "from_zone": (assets_by_ip.get(row.get("src_ip")) or {}).get("zone"),
            "to": (assets_by_ip.get(row.get("dst_ip")) or {}).get("name") or row.get("dst_ip") or "未知目标",
            "to_zone": (assets_by_ip.get(row.get("dst_ip")) or {}).get("zone"),
            "techniques": map_techniques(row),
            "alert_id": row["id"],
        } for row in members]
        incidents.append({
            "id": identifier,
            "src_ip": key[0], "dst_ip": key[1], "protocol": key[2],
            "alert_ids": [row["id"] for row in members],
            "alert_count": len(members),
            "first_seen": members[0].get("observed_at"), "last_seen": members[-1].get("observed_at"),
            "source_asset": (source or {}).get("name"), "target_asset": (target or {}).get("name"),
            "relation": relation,
            "priority_score": score,
            "priority": "P1" if score >= 70 else "P2" if score >= 45 else "P3",
            "score_method": method,
            "factors": [{"name": name, "label": FACTOR_LABELS[name], "points": vector[name]}
                        for name in FACTOR_NAMES if vector[name]],
            "techniques": [{"id": t, "matrix": TECHNIQUES[t][0], "name": TECHNIQUES[t][1], "name_zh": TECHNIQUES[t][2]}
                           for t in techniques],
            "mitigations": [{"id": m, "text": MITIGATIONS[m], "status": "suggested_needs_approval"}
                            for m in mitigation_ids],
            "attack_path": path,
            "feedback": feedback.get(identifier),
            "assessment": "candidate",
        })
    by_index = list(incidents)
    attack_chains = []
    for path in paths:
        steps = [by_index[i] for i in path]
        attack_chains.append({
            "id": hashlib.sha256("|".join(step["id"] for step in steps).encode()).hexdigest()[:12],
            "incident_ids": [step["id"] for step in steps],
            "hops": [{"from": step["source_asset"] or step["src_ip"], "to": step["target_asset"] or step["dst_ip"],
                      "first_seen": step["first_seen"], "priority": step["priority"],
                      "techniques": [t["id"] for t in step["techniques"]]} for step in steps],
            "max_score": max(step["priority_score"] for step in steps),
            "assessment": "candidate_path",
        })
    attack_chains.sort(key=lambda row: (-row["max_score"], -len(row["hops"])))
    incidents.sort(key=lambda row: (-row["priority_score"], row["first_seen"] or ""))
    return {
        "incidents": incidents,
        "attack_chains": attack_chains,
        "path_coverage": path_coverage,
        "summary": {"alerts": len(alerts), "incidents": len(incidents),
                    "compression_ratio": round(len(alerts) / len(incidents), 2) if incidents else None,
                    "score_method": "learned_from_feedback" if model else "rule_weights",
                    "feedback_labels": len(samples), "learn_min_labels": LEARN_MIN_LABELS,
                    "attack_chains": len(attack_chains),
                    "window_seconds": window_seconds},
        "model": None if model is None else {"weights": {k: round(v, 4) for k, v in model["weights"].items()},
                                             "bias": round(model["bias"], 4), "labels": model["labels"]},
    }
