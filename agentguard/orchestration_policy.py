"""Versioned, host-bounded orchestration policy registry.

Policies control *bounded* multi-agent orchestration dimensions only:
- Agent role division strategy
- Task dependency DAG template
- Structured prompt directives (appended to immutable host safety prompts)
- Collaboration bounds (max_parallel, max_rechecks, critic recheck, 8KB budget)
- Admission & exit gate thresholds

A policy can never disable host evidence verification, grant write/shell/network
tools, bypass citation checks, or allow forbidden assertions.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
import json
import re
import threading
import uuid

from .security import EventChain, ZERO_HASH, digest

SCHEMA_VERSION = 1
MAX_POLICIES = 64
DEFAULT_CONTEXT_BUDGET_BYTES = 8192

ROLE_DIVISIONS = (
    "by_evidence_kind",
    "split_high_volume_logs",
    "network_protocol_coupled",
    "asset_first_enrichment",
)
DEPENDENCY_TOPOLOGIES = (
    "parallel_independent",
    "config_before_log",
    "network_before_correlator",
    "asset_before_protocol",
    "sequential_strict",
)
BACKENDS = ("auto", "langgraph", "stdlib_fallback")
PRIORITIES = ("P1", "P2", "P3")
_POLICY_ID = re.compile(r"POL-[A-Za-z0-9_-]{3,40}\Z")


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _valid_events(events):
    previous = ZERO_HASH
    if not isinstance(events, list) or len(events) > 500:
        return False
    for index, event in enumerate(events, 1):
        if not isinstance(event, dict) or event.get("seq") != index or event.get("prev_hash") != previous:
            return False
        if event.get("hash") != digest({key: value for key, value in event.items() if key != "hash"}):
            return False
        previous = event["hash"]
    return True


def default_policy():
    """Return the immutable baseline orchestration policy."""
    return {
        "id": "POL-baseline-v1",
        "version": 1,
        "name": "基线多 Agent 编排策略",
        "parent_id": None,
        "status": "active",
        "created_at": "2026-12-15T00:00:00.000Z",
        "source_candidate_id": None,
        "role_division": "by_evidence_kind",
        "dependency_topology": "parallel_independent",
        "prompt_profile": {
            "plan_directive": "按证据类型与最小权限分工，避免跨角色越权读取。",
            "worker_directive": "仅引用当前任务 evidence_ids 内直接存在的原始记录，不推测未提供事实。",
            "review_directive": "逐条对照原始证据核验候选引用，无直接支持一律拒绝。",
            "strict_citation_reminder": False,
            "context_focus": "balanced",
        },
        "collaboration": {
            "max_parallel": 2,
            "max_rechecks": 2,
            "enable_critic_recheck": True,
            "context_budget_bytes": DEFAULT_CONTEXT_BUDGET_BYTES,
            "preferred_backend": "auto",
        },
        "gate_thresholds": {
            "context_budget_bytes": DEFAULT_CONTEXT_BUDGET_BYTES,
            "min_priority_for_admit": "P2",
            "max_missing_evidence_ratio": 0.5,
            "require_escalation_signal": True,
        },
        "notes": "默认基线：按证据类型分工、无依赖任务并行、8KB 上下文预算、宿主强制核验。",
    }


def validate_policy(policy):
    """Validate and return a normalized copy of an orchestration policy."""
    if not isinstance(policy, dict):
        raise ValueError("编排策略必须是 JSON 对象")
    ident = policy.get("id")
    if not isinstance(ident, str) or not _POLICY_ID.fullmatch(ident):
        raise ValueError("编排策略 ID 格式无效")
    version = policy.get("version")
    if type(version) is not int or version < 1 or version > 10000:
        raise ValueError("编排策略版本号无效")
    name = policy.get("name")
    if not isinstance(name, str) or not 1 <= len(name.strip()) <= 120:
        raise ValueError("编排策略名称无效")
    role_division = policy.get("role_division")
    if role_division not in ROLE_DIVISIONS:
        raise ValueError("不支持的 Agent 分工模式：" + str(role_division))
    dep_topology = policy.get("dependency_topology")
    if dep_topology not in DEPENDENCY_TOPOLOGIES:
        raise ValueError("不支持的任务依赖拓扑：" + str(dep_topology))
    status = policy.get("status", "candidate")
    if status not in ("active", "candidate", "archived", "rolled_back"):
        raise ValueError("编排策略状态无效")

    prompts = policy.get("prompt_profile")
    if not isinstance(prompts, dict):
        raise ValueError("缺少 prompt_profile")
    norm_prompts = {}
    for key in ("plan_directive", "worker_directive", "review_directive"):
        text = prompts.get(key, "")
        if not isinstance(text, str) or len(text) > 300 or any(ord(c) < 32 for c in text):
            raise ValueError(f"提示词指令 {key} 无效或超长")
        norm_prompts[key] = text.strip()
    norm_prompts["strict_citation_reminder"] = bool(prompts.get("strict_citation_reminder", False))
    focus = prompts.get("context_focus", "balanced")
    if focus not in ("balanced", "high_signal_compact", "cross_role_witness", "citation_strict"):
        raise ValueError("context_focus 超出允许范围")
    norm_prompts["context_focus"] = focus

    collab = policy.get("collaboration")
    if not isinstance(collab, dict):
        raise ValueError("缺少 collaboration 配置")
    max_parallel = collab.get("max_parallel", 2)
    max_rechecks = collab.get("max_rechecks", 2)
    budget = collab.get("context_budget_bytes", DEFAULT_CONTEXT_BUDGET_BYTES)
    backend = collab.get("preferred_backend", "auto")
    if type(max_parallel) is not int or not 1 <= max_parallel <= 3:
        raise ValueError("max_parallel 必须在 1 到 3 之间")
    if type(max_rechecks) is not int or not 0 <= max_rechecks <= 2:
        raise ValueError("max_rechecks 必须在 0 到 2 之间")
    if type(budget) is not int or not 1024 <= budget <= 32768:
        raise ValueError("context_budget_bytes 必须在 1024 到 32768 之间")
    if backend not in BACKENDS:
        raise ValueError("preferred_backend 超出允许范围")

    gates = policy.get("gate_thresholds")
    if not isinstance(gates, dict):
        raise ValueError("缺少 gate_thresholds 配置")
    gate_budget = gates.get("context_budget_bytes", budget)
    min_priority = gates.get("min_priority_for_admit", "P2")
    max_missing = gates.get("max_missing_evidence_ratio", 0.5)
    if type(gate_budget) is not int or not 1024 <= gate_budget <= 32768:
        raise ValueError("准入上下文预算必须在 1024 到 32768 之间")
    if min_priority not in PRIORITIES:
        raise ValueError("min_priority_for_admit 必须是 P1、P2 或 P3")
    if not isinstance(max_missing, (int, float)) or isinstance(max_missing, bool) or not 0.0 <= float(max_missing) <= 1.0:
        raise ValueError("max_missing_evidence_ratio 必须在 0.0 到 1.0 之间")

    notes = policy.get("notes", "")
    if not isinstance(notes, str) or len(notes) > 400:
        raise ValueError("策略说明无效")

    return {
        "id": ident,
        "version": version,
        "name": name.strip(),
        "parent_id": policy.get("parent_id"),
        "status": status,
        "created_at": str(policy.get("created_at") or _now()),
        "source_candidate_id": policy.get("source_candidate_id"),
        "role_division": role_division,
        "dependency_topology": dep_topology,
        "prompt_profile": norm_prompts,
        "collaboration": {
            "max_parallel": max_parallel,
            "max_rechecks": max_rechecks,
            "enable_critic_recheck": bool(collab.get("enable_critic_recheck", True)),
            "context_budget_bytes": budget,
            "preferred_backend": backend,
        },
        "gate_thresholds": {
            "context_budget_bytes": gate_budget,
            "min_priority_for_admit": min_priority,
            "max_missing_evidence_ratio": round(float(max_missing), 3),
            "require_escalation_signal": bool(gates.get("require_escalation_signal", True)),
        },
        "notes": notes.strip(),
    }


def diff_policies(baseline, candidate):
    """Compute human-readable structured changes between two policies."""
    changes = []
    for field in ("role_division", "dependency_topology"):
        if baseline.get(field) != candidate.get(field):
            changes.append({"field": field, "before": baseline.get(field), "after": candidate.get(field)})
    for section in ("prompt_profile", "collaboration", "gate_thresholds"):
        base_sec = baseline.get(section) or {}
        cand_sec = candidate.get(section) or {}
        for key in sorted(set(base_sec) | set(cand_sec)):
            if base_sec.get(key) != cand_sec.get(key):
                changes.append({
                    "field": f"{section}.{key}",
                    "before": base_sec.get(key),
                    "after": cand_sec.get(key),
                })
    return changes


def apply_policy_to_plan(base_tasks, policy, views=None):
    """Transform a deterministic role task list according to policy division & DAG rules.

    Always preserves total evidence coverage, role scope separation, <=4 tasks,
    and strict acyclicity. When sharding high-volume logs, groups by client IP
    when views are provided so brute-force bursts stay inside one worker shard.
    """
    if not base_tasks or not isinstance(policy, dict):
        return deepcopy(base_tasks)
    tasks = deepcopy(base_tasks)
    division = policy.get("role_division", "by_evidence_kind")
    topology = policy.get("dependency_topology", "parallel_independent")

    # 1) Role division: split high-volume log tasks into bounded shards (up to 4 total tasks)
    if division == "split_high_volume_logs" and len(tasks) < 4:
        expanded = []
        for task in tasks:
            ids = list(task.get("evidence_ids") or [])
            if task.get("role") == "log" and len(ids) >= 6 and len(expanded) + (len(tasks) - len(expanded)) < 4:
                shard_a, shard_b = [], []
                if isinstance(views, dict):
                    by_ip = {}
                    for eid in ids:
                        ip = ((views.get(eid) or {}).get("content") or {}).get("ip", "_none")
                        by_ip.setdefault(ip, []).append(eid)
                    groups = sorted(by_ip.values(), key=len, reverse=True)
                    if len(groups) >= 2:
                        for grp in groups:
                            target = shard_a if len(shard_a) <= len(shard_b) else shard_b
                            target.extend(grp)
                if not shard_a or not shard_b:
                    mid = len(ids) // 2
                    shard_a, shard_b = ids[:mid], ids[mid:]
                expanded.append({
                    "id": task["id"] + "a",
                    "role": task["role"],
                    "goal": task["goal"] + "（高密日志分片 A · 按来源聚合）",
                    "evidence_ids": shard_a,
                    "depends_on": list(task.get("depends_on") or []),
                })
                expanded.append({
                    "id": task["id"] + "b",
                    "role": task["role"],
                    "goal": task["goal"] + "（高密日志分片 B · 按来源聚合）",
                    "evidence_ids": shard_b,
                    "depends_on": list(task.get("depends_on") or []),
                })
            else:
                expanded.append(task)
        if len(expanded) <= 4:
            tasks = expanded

    # 2) Dependency topology: inject acyclic depends_on edges by role semantics
    by_role = {}
    for task in tasks:
        by_role.setdefault(task["role"], []).append(task["id"])

    if topology == "config_before_log":
        config_ids = by_role.get("config", [])
        if config_ids:
            for task in tasks:
                if task["role"] == "log":
                    task["depends_on"] = list(dict.fromkeys([*task.get("depends_on", []), *config_ids]))
    elif topology == "network_before_correlator":
        net_ids = by_role.get("network", []) + by_role.get("process", [])
        if net_ids:
            for task in tasks:
                if task["role"] == "correlator":
                    task["depends_on"] = list(dict.fromkeys([*task.get("depends_on", []), *net_ids]))
    elif topology == "asset_before_protocol":
        anchor_ids = by_role.get("config", []) + by_role.get("network", [])
        if anchor_ids:
            for task in tasks:
                if task["role"] in ("log", "process", "correlator"):
                    deps = [dep for dep in anchor_ids if dep != task["id"]]
                    task["depends_on"] = list(dict.fromkeys([*task.get("depends_on", []), *deps]))
    elif topology == "sequential_strict":
        for index in range(1, len(tasks)):
            prev_id = tasks[index - 1]["id"]
            if prev_id not in tasks[index].get("depends_on", []):
                tasks[index]["depends_on"] = [*tasks[index].get("depends_on", []), prev_id]

    return tasks


def compose_prompt(base_prompt, policy, section):
    """Append bounded policy prompt directive to an immutable host base prompt."""
    if not isinstance(policy, dict):
        return base_prompt
    profile = policy.get("prompt_profile") or {}
    directive = profile.get(section)
    extras = []
    if isinstance(directive, str) and directive.strip():
        extras.append("【当前编排策略补充指令】" + directive.strip())
    if profile.get("strict_citation_reminder"):
        extras.append("【引用硬约束】每条结论必须精确引用原始 evidence_ids，禁止引用跨任务或未提供编号，禁止使用已确认入侵/立即封禁等断言。")
    if not extras:
        return base_prompt
    return base_prompt + "\n" + "\n".join(extras)


class PolicyRegistry:
    """Append-only, hash-chained local registry for active orchestration policies."""

    def __init__(self, app, writer):
        self.app = app
        self.write = writer
        self.path = app.data_dir / "orchestration_policy.json"
        self.lock = threading.RLock()
        baseline = default_policy()
        self.value = {
            "schema_version": SCHEMA_VERSION,
            "active_policy_id": baseline["id"],
            "policies": [baseline],
            "events": [],
        }
        if self.path.exists():
            try:
                loaded = json.loads(self.path.read_text(encoding="utf-8"))
                if self._valid(loaded):
                    self.value = loaded
                else:
                    self.value["recovery_notice"] = "编排策略账本无法校验；已回退至基线策略，未覆盖原文件。"
            except (OSError, ValueError, TypeError):
                self.value["recovery_notice"] = "编排策略账本无法读取；已回退至基线策略，未覆盖原文件。"

    @staticmethod
    def _valid(value):
        if not isinstance(value, dict) or value.get("schema_version") != SCHEMA_VERSION:
            return False
        policies = value.get("policies")
        if not isinstance(policies, list) or not policies or len(policies) > MAX_POLICIES:
            return False
        if not _valid_events(value.get("events")):
            return False
        seen = set()
        for item in policies:
            try:
                norm = validate_policy(item)
            except ValueError:
                return False
            if norm["id"] in seen:
                return False
            seen.add(norm["id"])
        return value.get("active_policy_id") in seen

    def _save(self):
        self.write(self.path, self.value)

    def _append(self, kind, message, data):
        chain = EventChain()
        chain.events = deepcopy(self.value["events"])
        chain.append("policy_registry", "orchestration_policy", kind, "ok", message, data)
        self.value["events"] = chain.events

    def active(self):
        with self.lock:
            target = self.value["active_policy_id"]
            for item in self.value["policies"]:
                if item["id"] == target:
                    return deepcopy(item)
            return default_policy()

    def get(self, policy_id):
        with self.lock:
            for item in self.value["policies"]:
                if item["id"] == policy_id:
                    return deepcopy(item)
        return None

    def next_version(self):
        with self.lock:
            return max((item["version"] for item in self.value["policies"]), default=1) + 1

    def promote(self, candidate_policy, reason="", ab_summary=None):
        """Activate a validated candidate policy and archive the previous active one."""
        with self.lock:
            if self.value.get("recovery_notice"):
                raise ValueError(self.value["recovery_notice"])
            if len(self.value["policies"]) >= MAX_POLICIES:
                raise ValueError("编排策略版本数已达上限")
            previous = self.active()
            prepared = deepcopy(candidate_policy)
            prepared["status"] = "active"
            prepared["parent_id"] = previous["id"]
            prepared["version"] = self.next_version()
            if not prepared.get("id") or any(p["id"] == prepared["id"] for p in self.value["policies"]):
                prepared["id"] = f"POL-v{prepared['version']}-{uuid.uuid4().hex[:8]}"
            prepared["created_at"] = _now()
            validated = validate_policy(prepared)
            for item in self.value["policies"]:
                if item["status"] == "active":
                    item["status"] = "archived"
            self.value["policies"].append(validated)
            self.value["active_policy_id"] = validated["id"]
            self._append(
                "policy_promoted",
                "离线 A/B 验证通过，上线新编排策略",
                {
                    "previous_policy_id": previous["id"],
                    "new_policy_id": validated["id"],
                    "version": validated["version"],
                    "reason": str(reason or "")[:300],
                    "diff": diff_policies(previous, validated),
                    "ab_summary": deepcopy(ab_summary) if isinstance(ab_summary, dict) else None,
                },
            )
            self._save()
            return deepcopy(validated)

    def rollback(self, target_policy_id, reason="人工回滚至历史编排策略"):
        """Roll back the active pointer to a previously stored policy."""
        with self.lock:
            if self.value.get("recovery_notice"):
                raise ValueError(self.value["recovery_notice"])
            target = next((p for p in self.value["policies"] if p["id"] == target_policy_id), None)
            if target is None:
                raise ValueError("目标编排策略不存在")
            previous_id = self.value["active_policy_id"]
            if previous_id == target_policy_id:
                return deepcopy(target)
            for item in self.value["policies"]:
                if item["id"] == previous_id:
                    item["status"] = "rolled_back"
                elif item["id"] == target_policy_id:
                    item["status"] = "active"
            self.value["active_policy_id"] = target_policy_id
            self._append(
                "policy_rolled_back",
                "已回滚至历史编排策略",
                {"from_policy_id": previous_id, "to_policy_id": target_policy_id, "reason": str(reason or "")[:300]},
            )
            self._save()
            return deepcopy(target)

    def status(self):
        from .graph_orchestrator import langgraph_status
        with self.lock:
            return {
                "schema_version": SCHEMA_VERSION,
                "active_policy_id": self.value["active_policy_id"],
                "active_policy": self.active(),
                "policies": deepcopy(self.value["policies"]),
                "event_count": len(self.value["events"]),
                "chain_valid": _valid_events(self.value["events"]),
                "graph_runtime": langgraph_status(),
                "recovery_notice": self.value.get("recovery_notice"),
            }
