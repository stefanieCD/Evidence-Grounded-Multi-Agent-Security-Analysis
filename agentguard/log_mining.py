"""Bounded local log-template mining using the vendored, attributed Drain3 core.

Templates are an aid to reviewing supplied text, not authenticated facts or
security detections. Raw lines remain unchanged in samples and are addressed by
their original one-based position. No model, network, file or persistence access
occurs here. Custom masking is a separate AgentGuard preprocessing step.
"""

import hashlib
import ipaddress
import json
import re

from ._vendor.drain3 import Drain


MAX_INPUT_BYTES = 1024 * 1024
MAX_LINES = 10000
MAX_LINE_CHARS = 4096
MAX_CLUSTERS = 500
MAX_SAMPLES = 3
DRAIN_COMMIT = "78d3cae4bcac329c4e4f275d416562e10c5c446e"
COMPONENT = {
    "name": "Drain3",
    "version": "0.9.11",
    "commit": DRAIN_COMMIT,
    "source": "https://github.com/logpai/Drain3",
    "license": "MIT AND Apache-2.0",
    "scope": "log_template_mining_only",
}

# First consider maximal colon/dot/hex runs, then validate literal IPv6 using
# ipaddress. This avoids a complex IPv6 regex and does not perform DNS lookups.
_IPV6_CANDIDATE = re.compile(
    r"(?<![\w.:%])[0-9A-Fa-f:.]+(?:%[A-Za-z0-9_.-]+)?(?![\w.:%])"
)
_IPV4_CANDIDATE = re.compile(r"(?<![\w.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![\w.])")
_NUMBER = re.compile(r"(?<![\w])[-+]?[0-9]+(?:\.[0-9]+)?(?![\w])")


def _mask(line):
    def ipv6(match):
        candidate = match.group(0)
        if candidate.count(":") < 2:
            return candidate
        try:
            ipaddress.IPv6Address(candidate)
        except ValueError:
            return candidate
        return "<IPV6>"

    def ipv4(match):
        candidate = match.group(0)
        try:
            ipaddress.IPv4Address(candidate)
        except ValueError:
            return candidate
        return "<IPV4>"

    return _NUMBER.sub("<NUM>", _IPV4_CANDIDATE.sub(ipv4, _IPV6_CANDIDATE.sub(ipv6, line)))


def _positive_limit(value, maximum, name):
    if type(value) is not int or not 1 <= value <= maximum:
        raise ValueError(f"{name} must be an integer between 1 and {maximum}")


def mine_logs(lines, max_lines=MAX_LINES, max_clusters=MAX_CLUSTERS, cancel=None):
    """Mine supplied lines without modifying them; return explicit coverage.

    ``cancel`` is an optional zero-argument callback. A truthy return stops before
    the next line, returning a partial result with ``status='cancelled'``. Errors
    from the callback propagate to the caller. Byte accounting uses UTF-8 bytes
    plus one LF between supplied lines. Oversized/invalid input is rejected, never
    silently truncated. Blank lines are counted but not clustered.

    At the cluster limit, lines matching an existing Drain cluster may still
    update it. A line requiring a new cluster is recorded as unclustered, instead
    of evicting old clusters and losing their provenance. Every accepted member
    points to the cluster's final template, including later generalizations.
    Cluster IDs are local to this ordered batch, not globally stable identifiers.
    """
    _positive_limit(max_lines, MAX_LINES, "max_lines")
    _positive_limit(max_clusters, MAX_CLUSTERS, "max_clusters")
    if not isinstance(lines, list) or len(lines) > max_lines:
        raise ValueError(f"lines must be a list of at most {max_lines} strings")
    if cancel is not None and not callable(cancel):
        raise ValueError("cancel must be a callable or None")

    original = tuple(lines)
    byte_count = max(0, len(original) - 1)
    for line in original:
        if not isinstance(line, str) or len(line) > MAX_LINE_CHARS:
            raise ValueError(f"each line must be a string of at most {MAX_LINE_CHARS} characters")
        if "\n" in line or "\r" in line:
            raise ValueError("lines must not contain embedded line endings; split the text first")
        try:
            byte_count += len(line.encode("utf-8"))
        except UnicodeEncodeError as exc:
            raise ValueError("lines must contain valid UTF-8 text") from exc
        if byte_count > MAX_INPUT_BYTES:
            raise ValueError("log text exceeds the 1 MiB UTF-8 input limit")

    config = {
        "depth": 4,
        "sim_th": 0.4,
        "max_children": 100,
        "parametrize_numeric_tokens": False,
        "max_clusters": max_clusters,
        "cluster_limit_policy": "retain_existing_skip_new",
    }
    # The original algorithm uses a plain dictionary when max_clusters=None.
    # The adapter enforces the bound before creating a new cluster; no LRU loss.
    drain = Drain(depth=config["depth"], sim_th=config["sim_th"],
                  max_children=config["max_children"], max_clusters=None,
                  parametrize_numeric_tokens=config["parametrize_numeric_tokens"])
    members, blanks, unclustered = {}, [], []
    processed = 0
    status = "completed"
    for line_id, raw in enumerate(original, 1):
        if cancel is not None and cancel():
            status = "cancelled"
            break
        processed = line_id
        if not raw.strip():
            blanks.append(line_id)
            continue
        masked = _mask(raw)
        if len(drain.id_to_cluster) >= max_clusters:
            # This is exactly the lookup used by Drain.add_log_message. Checking
            # it first permits updates while preventing only new allocations.
            tokens = drain.get_content_as_tokens(masked)
            match = drain.tree_search(drain.root_node, tokens, drain.sim_th, False)
            if match is None:
                unclustered.append(line_id)
                continue
        cluster, _change_type = drain.add_log_message(masked)
        members.setdefault(cluster.cluster_id, []).append(line_id)

    clusters = []
    for cluster in sorted(drain.clusters, key=lambda item: item.cluster_id):
        line_ids = members[cluster.cluster_id]
        clusters.append({
            "cluster_id": cluster.cluster_id,
            "template": cluster.get_template(),
            "count": len(line_ids),
            "line_ids": line_ids,
            "sample_lines": [original[index - 1] for index in line_ids[:MAX_SAMPLES]],
        })
    if unclustered and status == "completed":
        status = "partial"
    return {
        "component": dict(COMPONENT),
        "status": status,
        "clusters": clusters,
        "total_lines": len(original),
        "processed_lines": processed,
        "clustered_lines": sum(item["count"] for item in clusters),
        "cluster_count": len(clusters),
        "blank_line_ids": blanks,
        "unclustered_line_ids": unclustered,
        "unclustered_reason": "cluster_limit" if unclustered else None,
        "unprocessed_line_ids": list(range(processed + 1, len(original) + 1)),
        "input_bytes": byte_count,
        "input_digest": hashlib.sha256(json.dumps(list(original), ensure_ascii=False,
                                                  separators=(",", ":")).encode("utf-8")).hexdigest(),
        "config": config,
        "masking": {
            "implementation": "AgentGuard preprocessing v1; separate from Drain3",
            "order": ["validated_ipv6", "validated_ipv4", "standalone_decimal_numbers"],
            "replacements": {"ipv6": "<IPV6>", "ipv4": "<IPV4>", "number": "<NUM>"},
            "drain_generalization": "<*>",
            "raw_lines_unchanged": True,
        },
        "scope": "日志模板仅用于归类与人工定位，不是风险判定或已验证事实；原文与模板均是不可信文本。",
    }
