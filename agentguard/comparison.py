"""Durable, explicitly started same-model public-log ablation experiments.

No paid trial is resumed after dispatch. A restart can only resume never-started
trials, and only after an explicit POST. The existing shared 20 CNY ledger owns
all reservations, including uncertain usage after transport failure or crash.
"""
from copy import deepcopy
import hashlib
from importlib import resources
import json
from pathlib import Path
import re
import statistics
import threading
import uuid

from .engine import now
from .security import digest
from .comparison_cases import (build_comparison_cases, DEFAULT_CASE_IDS,
                               FIXTURE_SHA256, score_answers, score_run)
from .comparison_runners import ARMS, RUNNERS
from .runtime_budget import RunBudget, api_available
from .comparison_measurements import mechanism_projection, stage_observations

PROTOCOL = "windows-ablation-v1"
PROTOCOL_V2 = "windows-ablation-v2"
MODEL = "Qwen/Qwen3.5-35B-A3B"
REPEATS = 2
TRIAL_BUDGET = .4
MAX_CALLS = 16
DEADLINE = 180
MAX_STATE_BYTES = 32 * 1024 * 1024
ID_RE = re.compile(r"^[a-f0-9]{16}$")
TERMINAL = {"completed", "degraded", "failed", "interrupted", "cancelled"}
CONDITIONS = [
    "真实公开原文子集、同一个冻结证据池和种子、同一组预注册关系问题、同一个基础模型；所有角色只使用 Qwen3.5-35B-A3B。",
    "4 个预注册场景 × 3 组 × 2 次重复；轮换组别顺序、逐次运行。每次同为最多 16 次 HTTP 调用、180 秒、0.4 元，传输重试与结构纠错保留。",
    "单 Agent：唯一模型调查员读取宿主目录与授权证据，保留会话、自行补证和再次核对；宿主材料交付不是独立模型 Agent。",
    "固定多 Agent：确定性角色分工、首轮关系补证和复核，停用按分歧追加补证。闭环组：实际 AdaptiveWindowsRunner 的模型规划、并行分析、补证及分歧续查。",
    "闭环组仅固定共同初始问题并记录原始响应；本实验联合比较动态分工与分歧续查，不分别归因每个机制。",
    "各组共同预留最后一次请求及40秒，使用同一最终回答提示直接读取已披露原文、回答全部冻结问题；不提供宿主关系见证或正确答案，不回写生产结论。核心最多15次/140秒，总计仍不超过16次/180秒。",
    "评分核对原始日志的字段关系和引用，不衡量恶意判断、攻击检出率或完整取证能力。原始模型答案与守卫后结果分开，空引用不记为100%。",
    "失败、超时、缺答均保留在固定分母；没有模型回答的宿主缺证判定不算模型正确。固定子集两次重复只是探索性结果，不代表统计显著性或生产优越性。",
    "成本按服务商返回 token 估算，未知用量继续预占；复用既有累计20元台账，不另开预算。重启不重复任何已派发的付费试验。",
]

CONDITIONS_V2 = [
    "同一批未改写的公开 Windows/Sysmon 原文、相同种子和问题、同一 Qwen3.5-35B-A3B 模型；分批投递计划在调用前冻结，原始时间、GUID、主机和来源不变。",
    "4 个场景 × 3 组 × 2 次重复，轮换组别顺序。每次最多24次实际HTTP请求、240秒、0.50元；总最坏预占12元，仍使用此前累计20元共享预算。",
    "每场景分为3个受控投递批次，批次在相同逻辑调查阶段到达；这是可重复的流式测试计划，不声称还原原系统的网络到达时序。三组收到全部相同批次，未来批次内容不得提前披露。",
    "单 Agent 保留同一调查员会话，逐批自行查询和复核；固定多 Agent 在每个新批次都进行固定角色分析、一次关系补证和复核；闭环组动态分工并在真实未解决问题或复核分歧后按需继续查证。",
    "固定组也有每批完整分析机会；单 Agent 与闭环组共享查询权限和续查限制。不得用只给闭环后续数据、额外预算或评分答案制造优势。",
    "实际并行以执行记录为准。日志线索冲突、证据暂缺、模型保留未知、模型意见分歧和格式修复分开记录；没有发生分歧或再次复核时如实记零。",
    "第4场景为已知历史失误回归：三组接收同一段已审计旧运行保存的模型意见片段，非完整API原始响应；它只是待核验材料，不是正确答案，不继承旧证据权限，也不计本轮新分歧。",
    "每批模型复核按当时已披露材料独立评分，最终问题按全池关系评分；新增证据不能倒填之前答案。共同最终问答单独显示，计入请求、费用和时间。",
    "预留一次最终问答及40秒；核心最多23次请求、200秒。重复、超时、修复、未答和失败均保留；不重新运行付费试验挑选较好结果。",
    "这是预注册小样本工程对照，不是攻击检测准确率、独立盲测或统计显著性证明；同输入最终问答波动不能归因于协作结构。",
    "按返回token用量估算费用，未知用量继续预占；进程重启不重放任何已派发的付费试验，历史v1结果保留。",
]


def protocol_spec(protocol):
    if protocol == PROTOCOL:
        return {"id": PROTOCOL, "title": "首轮关系补证对照", "case_ids": DEFAULT_CASE_IDS,
                "fixture_sha256": FIXTURE_SHA256, "build": build_comparison_cases,
                "repeats": REPEATS, "calls": MAX_CALLS, "deadline": DEADLINE,
                "budget": TRIAL_BUDGET, "conditions": CONDITIONS}
    if protocol == PROTOCOL_V2:
        from . import comparison_cases_v020 as cases
        return {"id": PROTOCOL_V2, "title": "跨批次与多轮复核对照", "case_ids": cases.DEFAULT_CASE_IDS,
                "fixture_sha256": cases.FIXTURE_SHA256, "build": cases.build_comparison_cases,
                "repeats": 2, "calls": 24, "deadline": 240,
                "budget": .5, "conditions": CONDITIONS_V2}
    raise ValueError("不支持的冻结对比协议")


def _fraction(numerator, denominator):
    return {"numerator": numerator, "denominator": denominator,
            "value": round(numerator / denominator, 6) if denominator else None}


def code_fingerprint():
    names = ("comparison.py", "comparison_runners.py", "comparison_cases.py",
             "windows_adaptive.py", "windows_multi_agent.py", "multi_agent.py",
             "windows_incidents.py", "windows_case.py", "model.py", "runtime_budget.py",
             "model_routing.py", "windows_context_flow.py", "windows_investigation_audit.py",
             "comparison_cases_v020.py", "comparison_measurements.py")
    rows = {name: hashlib.sha256(resources.files("agentguard").joinpath(name).read_bytes()).hexdigest()
            for name in names}
    return {"files": rows, "sha256": digest(rows)}


def fixed_settings(settings):
    result = deepcopy(settings)
    result.update(model=MODEL, routing_mode="fixed", role_models={}, model_pool=[MODEL])
    # Runtime callbacks belong to each fresh trial, never copy an old meter.
    result.pop("_call_observer", None)
    result.pop("_budget_summary", None)
    return result


def score_trial(fixture, run):
    answer_scorer, run_scorer = score_answers, score_run
    if fixture.get("protocol") == PROTOCOL_V2:
        from .comparison_cases_v020 import score_answers as answer_scorer, score_run as run_scorer
    investigation = run.get("collaboration", {}).get("investigation", {})
    disclosed = investigation.get("coverage", {}).get("disclosed_evidence_ids", [])
    readouts = [e["data"] for e in run.get("events", []) if e.get("kind") == "comparison_final_readout"]
    readout = readouts[-1] if readouts else {}
    attempts = [e["data"] for e in run.get("events", [])
                if e.get("kind") in ("comparison_final_readout", "comparison_readout_missing")]
    measurement = attempts[-1] if attempts else {}
    answers = readout.get("response", {}).get("issue_decisions", [])
    raw = answer_scorer(fixture, answers, readout.get("disclosed_evidence_ids", []))
    raw["measurement"] = "common_final_readout_before_guard_no_gold_or_host_witness"
    guarded = run_scorer(fixture, run)
    r, g = raw["counts"], guarded["counts"]
    usage = run.get("collaboration", {}).get("usage", {})
    metrics = {
        "raw_support_precision": _fraction(r["supported_citation_count"], r["citation_count"]),
        "guarded_support_precision": _fraction(g["supported_citation_count"], g["citation_count"]),
        "answer_accuracy": _fraction(r["supported_answered_questions"] + r["correct_abstentions"], r["questions"]),
        "guarded_answer_accuracy": _fraction(g["supported_answered_questions"] + g["correct_abstentions"], g["questions"]),
        "answer_coverage": _fraction(r["supported_answered_questions"], r["answerable_questions"]),
        "correct_abstention_rate": _fraction(r["correct_abstentions"], r["unanswerable_questions"]),
        "false_resolution_rate": _fraction(r["false_resolutions"], r["unanswerable_questions"]),
        "enrichment_recall": _fraction(g["disclosed_expected_evidence_count"], g["expected_evidence_count"]),
        "enrichment_gain": _fraction(g["disclosed_expected_evidence_count"] - g["seed_available_evidence_count"], g["expected_evidence_count"]),
        "raw_false_resolutions": r["false_resolutions"],
        "raw_invalid_answers": r["invalid_answers"],
        "raw_missing_answers": r["missing_answers"],
        "retrieved_records": investigation.get("coverage", {}).get("new_records", 0),
        "followup_rounds": len(investigation.get("followup_rounds", [])),
        "elapsed_ms": run.get("metrics", {}).get("elapsed_ms"),
        "model_calls": usage.get("model_calls", run.get("metrics", {}).get("model_calls", 0)),
        "estimated_cny": usage.get("estimated_cny", 0),
        "reserved_unknown_cny": usage.get("reserved_unknown_cny", 0),
        "input_tokens": sum(x.get("input_tokens", 0) for x in usage.get("by_model", {}).values()),
        "output_tokens": sum(x.get("output_tokens", 0) for x in usage.get("by_model", {}).values()),
        "usage_complete": usage.get("usage_complete", run.get("mode") == "demo"),
        "peak_parallel": run.get("collaboration", {}).get("metrics", {}).get("peak_parallel", 0),
        "semantic_repairs": len(run.get("collaboration", {}).get("review", {}).get("repairs", [])),
        "plan_repairs": len(run.get("collaboration", {}).get("plan_repairs", [])),
        "raw_review_response_count": sum(e.get("kind") == "comparison_raw_response" and
            e.get("data", {}).get("response_kind") == "review" for e in run.get("events", [])),
        "readout_available": bool(readouts),
        "readout_elapsed_ms": measurement.get("elapsed_ms"),
        "core_elapsed_ms": measurement.get("core_elapsed_ms"),
        "readout_model_calls": measurement.get("readout_model_calls", 0),
    }
    result = {"raw_answers": answers, "raw_score": raw,
              "guarded_score": guarded, "metrics": metrics,
              "audit_valid": run.get("audit", {}).get("valid") is True}
    if fixture.get("protocol") == PROTOCOL_V2:
        from .comparison_cases_v020 import score_stages
        projected = mechanism_projection(run)
        metrics.update(projected["metrics"])
        result["trace"] = projected["trace"]
        original, committed = stage_observations(fixture, run)
        stages, guarded_stages = score_stages(fixture, original), score_stages(fixture, committed)
        result.update(stage_observations=original, stage_scores=stages,
                      guarded_stage_observations=committed, guarded_stage_scores=guarded_stages)
        c = stages["counts"]
        metrics["stage_contract_errors"] = c.get("invalid_contract_answers", 0)
        for name, numerator, denominator in (
                ("stage_question_accuracy", "correct_question_stages", "question_stages"),
                ("stage_citation_precision", "supported_citation_count", "citation_count"),
                ("stage_evidence_recall", "covered_expected_evidence_count", "expected_evidence_count"),
                ("new_arrival_retrieval_recall", "newly_disclosed_expected_evidence_count", "newly_available_evidence_count"),
                ("correct_pending_abstention_rate", "correct_pending_abstentions", "temporarily_missing_questions"),
                ("premature_resolution_rate", "premature_resolutions", "temporarily_missing_questions")):
            metrics[name] = _fraction(c[numerator], c[denominator])
        gsc = guarded_stages["counts"]
        metrics["guarded_stage_question_accuracy"] = _fraction(gsc["correct_question_stages"], gsc["question_stages"])
    return result


def summarize_arms(trials):
    result = []
    fractions = ("raw_support_precision", "guarded_support_precision", "answer_accuracy",
                 "guarded_answer_accuracy", "answer_coverage", "enrichment_recall", "enrichment_gain",
                 "correct_abstention_rate", "false_resolution_rate",
                 "stage_question_accuracy", "stage_citation_precision", "stage_evidence_recall",
                 "new_arrival_retrieval_recall", "correct_pending_abstention_rate",
                 "premature_resolution_rate", "guarded_stage_question_accuracy")
    for arm, label in ARMS.items():
        rows = [r for r in trials if r["arm"] == arm]
        completed = [r for r in rows if r["status"] in TERMINAL]
        values = [r.get("metrics", {}) for r in completed]
        metrics = {"trials_total": len(rows), "trials_finished": len(completed),
                   "trials_completed": sum(r["status"] == "completed" for r in completed),
                   "trials_degraded": sum(r["status"] == "degraded" for r in completed),
                   "trials_failed": sum(r["status"] not in ("completed", "degraded") for r in completed)}
        # Pending trials are visible but are not yet a measured failed result.
        # At campaign completion every preregistered trial is in these totals.
        for key in fractions:
            metrics[key] = _fraction(sum(v.get(key, {}).get("numerator", 0) for v in values),
                                     sum(v.get(key, {}).get("denominator", 0) for v in values))
        for key in ("model_calls", "estimated_cny", "reserved_unknown_cny", "input_tokens", "output_tokens",
                    "raw_false_resolutions", "raw_invalid_answers", "raw_missing_answers", "retrieved_records", "followup_rounds", "semantic_repairs",
                    "enrichment_rounds", "disagreement_count", "evidence_disagreement_count", "re_review_rounds",
                    "stages_arrived", "stages_reviewed", "stage_contract_errors"):
            metrics[key] = round(sum(v.get(key, 0) or 0 for v in values), 8)
        for key in ("peak_parallel", "http_peak_parallel"):
            metrics[key] = max((v.get(key, 0) or 0 for v in values), default=0)
        elapsed = [v["elapsed_ms"] for v in values if isinstance(v.get("elapsed_ms"), (int, float))]
        metrics["latency_ms_mean"] = round(statistics.mean(elapsed), 2) if elapsed else None
        metrics["latency_ms_median"] = round(statistics.median(elapsed), 2) if elapsed else None
        metrics["latency_samples"] = len(elapsed)
        metrics["usage_complete"] = all(v.get("usage_complete") is True for v in values) if values else None
        result.append({"id": arm, "label": label, "metrics": metrics})
    return result


class ComparisonManager:
    def __init__(self, app, writer):
        self.app, self.writer = app, writer
        self.directory = Path(app.data_dir) / "comparisons"
        self.lock = threading.RLock()
        self.jobs, self.active_id, self.current_runner = {}, None, None
        self.recovery_notices = []
        self.directory.mkdir(parents=True, exist_ok=True)
        for path in sorted(self.directory.glob("*.json")):
            if not ID_RE.fullmatch(path.stem):
                continue
            try:
                value = self._read(path)
                if value.get("id") != path.stem or value.get("protocol") not in (PROTOCOL, PROTOCOL_V2):
                    continue
                changed = False
                for row in value["trials"]:
                    if row["status"] in ("reserved", "running"):
                        row.update(status="interrupted", error="进程中断；可能发生的模型调用不重放，原费用预占保留。", finished_at=now())
                        changed = True
                if value["status"] in ("running", "queued", "cancelling"):
                    value["status"] = "paused"
                    changed = True
                self.jobs[value["id"]] = value
                if changed:
                    self._hydrate_failed_scores(value)
                    self._persist(value)
            except (OSError, ValueError, KeyError, TypeError):
                # Never reconstruct/retry a possibly charged corrupt journal.
                self.recovery_notices.append({"id": path.stem,
                    "reason": "实验记录或冻结证据读取失败；保留文件，禁止新建重复付费实验。"})

    @staticmethod
    def _read(path):
        with Path(path).open("rb") as stream:
            raw = stream.read(MAX_STATE_BYTES + 1)
        if len(raw) > MAX_STATE_BYTES:
            raise ValueError("比较实验记录超过读取上限")
        return json.loads(raw)

    def _persist(self, job):
        job["updated_at"] = now()
        self.writer(self.directory / (job["id"] + ".json"), job)

    def _fixtures(self, job):
        fixtures = self._read(self.directory / (job["id"] + "-fixtures.json"))
        if digest(fixtures) != job["freeze"]["fixture_snapshot_digest"]:
            raise ValueError("冻结证据池或评分清单已变化，停止比较")
        return {row["id"]: row for row in fixtures}

    def _hydrate_failed_scores(self, job):
        fixtures = self._fixtures(job)
        for row in job["trials"]:
            if row["status"] in TERMINAL and "metrics" not in row:
                row.update(score_trial(fixtures[row["scenario_id"]], {}))
                ledger = self.app.integrations.ledger.get("jobs", {}).get(row["run_id"], {})
                row["metrics"].update(estimated_cny=ledger.get("estimated_cny", 0),
                                      reserved_unknown_cny=ledger.get("reserved_unknown_cny", 0),
                                      usage_complete=not bool(ledger.get("reserved_unknown_cny")))
                budget_path = self.app.integrations.budget_path.parent / "runtime-budgets" / (row["run_id"] + ".json")
                if budget_path.exists():
                    try:
                        meter = self._read(budget_path)
                        calls = meter.get("calls", [])
                        row["metrics"].update(model_calls=sum(c.get("http_attempted") is True for c in calls),
                            input_tokens=sum(c.get("input_tokens", 0) for c in calls),
                            output_tokens=sum(c.get("output_tokens", 0) for c in calls),
                            calls_complete=all(c.get("settled") is True for c in calls))
                    except (OSError, ValueError, TypeError):
                        row["metrics"].update(calls_complete=False)

    def _public(self, job):
        value = deepcopy(job)
        # Read only: current stages/actual events are visible while a trial is
        # running. Pending work is never scored as a completed result, and this
        # projection neither invokes a model nor mutates the durable journal.
        if job["protocol"] == PROTOCOL_V2:
            for row in value["trials"]:
                if row["status"] != "running":
                    continue
                run = self.app.get_run(row["run_id"])
                if run:
                    projected = mechanism_projection(run)
                    usage = run.get("collaboration", {}).get("usage", {})
                    row["trace"] = projected["trace"]
                    row["metrics"] = {**projected["metrics"],
                        "model_calls": run.get("metrics", {}).get("model_calls", 0),
                        "elapsed_ms": run.get("metrics", {}).get("elapsed_ms"),
                        "estimated_cny": usage.get("estimated_cny"),
                        "reserved_unknown_cny": usage.get("reserved_unknown_cny"),
                        "followup_rounds": len(run.get("collaboration", {}).get("investigation", {}).get("followup_rounds", []))}
        value["arms"] = summarize_arms(value["trials"])
        finished = sum(t["status"] in TERMINAL for t in value["trials"])
        active = next((t for t in value["trials"] if t["status"] in ("reserved", "running")), None)
        value["progress"] = {"completed": finished, "total": len(value["trials"]),
                             "active_arm": active["arm"] if active else None,
                             "active_case": active["scenario_id"] if active else None}
        return value

    def list(self):
        with self.lock:
            values = sorted(self.jobs.values(), key=lambda x: x["created_at"], reverse=True)[:10]
            return {"experiments": [self._public(v) for v in values],
                    "budget": self.app.integrations.budget(), "protocol": PROTOCOL_V2,
                    "protocols": [PROTOCOL, PROTOCOL_V2],
                    "conditions": CONDITIONS_V2, "recovery_notices": deepcopy(self.recovery_notices)}

    def get(self, identifier):
        with self.lock:
            if identifier not in self.jobs:
                raise ValueError("对比实验不存在")
            return self._public(self.jobs[identifier])

    def create(self, request):
        if (not isinstance(request, dict) or set(request) != {"protocol", "mode"}
                or request.get("protocol") not in (PROTOCOL, PROTOCOL_V2) or request.get("mode") not in ("api", "demo")):
            raise ValueError("只接受已冻结 windows-ablation-v1/v2 协议和 api/demo 模式")
        protocol = request["protocol"]
        spec = protocol_spec(protocol)
        with self.lock:
            if self.recovery_notices:
                raise ValueError("有未恢复的比较实验记录，不能新建可能重复计费的实验")
            existing = next((j for j in self.jobs.values() if j["protocol"] == protocol and j["mode"] == request["mode"]), None)
            if existing:
                # A repeated browser click/script invocation cannot create a
                # fresh paid copy of this fixed campaign.
                return {"id": existing["id"], "reused": True, "status": existing["status"]}
            if self.active_id:
                raise ValueError("已有对比实验运行中")
            settings = fixed_settings(self.app.settings)
            if request["mode"] == "api" and not api_available(settings):
                raise ValueError("真实对比需要已配置 SiliconFlow 官方密钥和已核价模型")
            total = len(spec["case_ids"]) * len(ARMS) * spec["repeats"]
            if request["mode"] == "api" and self.app.integrations.budget()["remaining_cny"] < total * spec["budget"]:
                raise ValueError("剩余累计预算不足以覆盖冻结实验的最坏预占，未开始任何调用")
            fixtures = spec["build"](spec["case_ids"])
            identifier = uuid.uuid4().hex[:16]
            snapshot = digest(fixtures)
            frozen_code = code_fingerprint()
            trials = []
            for repeat in range(1, spec["repeats"] + 1):
                for index, fixture in enumerate(fixtures):
                    order = list(ARMS)
                    offset = (index + repeat - 1) % len(order)
                    for arm in order[offset:] + order[:offset]:
                        trials.append({"id": "trial-%02d" % (len(trials) + 1),
                            "scenario_id": fixture["id"], "arm": arm, "repeat": repeat,
                            "status": "pending", "run_id": uuid.uuid4().hex[:16],
                            "model": MODEL, "case_digest": fixture["case"]["case_digest"],
                            "source_digest": digest(fixture["freeze"]["provenance"]),
                            "gold_digest": fixture["freeze"]["gold_sha256"]})
            job = {"schema_version": 2 if protocol == PROTOCOL_V2 else 1,
                   "id": identifier, "protocol": protocol, "title": spec["title"],
                   "status": "queued", "mode": request["mode"], "model": MODEL,
                   "repeats": spec["repeats"], "created_at": now(), "conditions": list(spec["conditions"]),
                   "limits": {"per_trial_calls": spec["calls"], "per_trial_seconds": spec["deadline"],
                              "per_trial_budget_cny": spec["budget"], "worst_case_cny": round(total * spec["budget"], 2)},
                   "freeze": {"fixture_snapshot_digest": snapshot, "fixture_sha256": spec["fixture_sha256"],
                              "code": frozen_code, "protocol_digest": digest({"protocol": protocol,
                                  "model": MODEL, "case_ids": spec["case_ids"], "repeats": spec["repeats"],
                                  "budget": spec["budget"], "calls": spec["calls"], "deadline": spec["deadline"],
                                  "conditions": spec["conditions"]})},
                   "budget_before": self.app.integrations.budget(),
                   "scenarios": [{"id": f["id"], "title": f["title"], "dataset_id": f["dataset_id"],
                                  "source_digest": digest(f["freeze"]["provenance"]),
                                  "gold_digest": f["freeze"]["gold_sha256"],
                                  "case_digest": f["case"]["case_digest"],
                                  "record_count": len(f["pool_records"]),
                                  "seed_count": len(f["incident"]["initial_evidence_ids"]),
                                  "question_count": len(f["questions"]),
                                  "evidence_provenance": deepcopy(f["evidence_provenance"]),
                                  "stages": deepcopy(f.get("stages", [])),
                                  "prior_opinions": deepcopy(f.get("prior_opinions", []))} for f in fixtures],
                   "trials": trials, "cancel_requested": False}
            # Freeze original case timestamps/projections once, before any
            # reservation. All arms and resumed pending trials read these bytes.
            self.writer(self.directory / (identifier + "-fixtures.json"), fixtures)
            self.jobs[identifier] = job
            self._persist(job)
            self._launch(job)
            return {"id": identifier, "reused": False, "status": job["status"]}

    def control(self, identifier, action):
        with self.lock:
            job = self.jobs.get(identifier)
            if job is None:
                raise ValueError("对比实验不存在")
            if action == "cancel":
                job["cancel_requested"] = True
                if self.active_id == identifier and self.current_runner:
                    self.current_runner.request_cancel()
                if self.active_id == identifier:
                    job["status"] = "cancelling"
                else:
                    for row in job["trials"]:
                        if row["status"] == "pending":
                            row.update(status="cancelled", finished_at=now(), error="尚未调用，用户取消")
                    job["status"] = "cancelled"
                    self._hydrate_failed_scores(job)
                self._persist(job)
            elif action == "resume":
                if self.recovery_notices:
                    raise ValueError("有未恢复的比较实验记录，不能继续可能重复计费的实验")
                if self.active_id:
                    raise ValueError("已有比较运行中")
                if job["status"] != "paused" or job.get("cancel_requested"):
                    raise ValueError("只有未取消的暂停实验可以继续尚未开始的试验")
                if job["freeze"]["code"] != code_fingerprint():
                    raise ValueError("实现版本已变化，不能混用实验结果或重放已派发调用")
                self._fixtures(job)
                self._launch(job)
            else:
                raise ValueError("不支持的比较实验操作")
            return {"id": identifier, "status": job["status"]}

    def _launch(self, job):
        self.active_id = job["id"]
        job["status"] = "running"
        self._persist(job)
        threading.Thread(target=self._work, args=(job["id"],), daemon=True).start()

    def _work(self, identifier):
        job = self.jobs[identifier]
        try:
            fixtures = self._fixtures(job)
            for trial in job["trials"]:
                with self.lock:
                    if trial["status"] != "pending":
                        continue
                    if job["cancel_requested"]:
                        trial.update(status="cancelled", finished_at=now(), error="未发起调用，后续试验取消")
                        trial.update(score_trial(fixtures[trial["scenario_id"]], {}))
                        self._persist(job)
                        continue
                    trial.update(status="reserved", started_at=now())
                    self._persist(job)  # Durable intent BEFORE budget/network.
                self._trial(job, trial, fixtures[trial["scenario_id"]])
            with self.lock:
                job.update(status="cancelled" if job["cancel_requested"] else "completed", finished_at=now(),
                           budget_after=self.app.integrations.budget())
                self._persist(job)
        except Exception as error:
            with self.lock:
                for row in job["trials"]:
                    if row["status"] in ("reserved", "running"):
                        row.update(status="interrupted", finished_at=now(),
                                   error="调度中断；原费用预占保留，已派发试验不重放。")
                job.update(status="paused", error="比较实验停止（" + type(error).__name__ + "）；不重放已派发试验。")
                try:
                    self._hydrate_failed_scores(job)
                    self._persist(job)
                except (OSError, ValueError, TypeError):
                    pass
        finally:
            with self.lock:
                self.active_id, self.current_runner = None, None

    def _trial(self, job, trial, fixture):
        meter, runner, registered = None, None, False
        result = {}
        limits = job["limits"]
        try:
            request = {"mode": job["mode"], "policy": "full", "max_calls": limits["per_trial_calls"],
                       "deadline_seconds": limits["per_trial_seconds"], "max_parallel": 1 if trial["arm"] == "single" else 3,
                       "budget_cny": limits["per_trial_budget_cny"] if job["mode"] == "api" else 0,
                       "objective": "核对共同预注册的原始日志关系问题；只在固定池中补证，不推断恶意或缺失日志。"}
            with self.app.lock:
                if self.app.active >= 2:
                    raise ValueError("本机已有两个运行；本试验记为失败而非偷偷重试")
                settings = fixed_settings(self.app.settings)
                runner = RUNNERS[trial["arm"]](trial["run_id"], request, fixture, settings, self.app.update)
                if job["mode"] == "api":
                    meter = RunBudget(self.app.integrations, trial["run_id"], settings,
                                      limits["per_trial_budget_cny"], limits["per_trial_calls"],
                                      extended_comparison=job["protocol"] == PROTOCOL_V2)
                    runner.settings["_call_observer"] = meter
                    runner.settings["_budget_summary"] = meter.summary
                self.app.update(runner.r, force=True)
                self.app.active += 1
                self.app.active_runners[trial["run_id"]] = runner
                registered = True
            with self.lock:
                self.current_runner = runner
                trial["status"] = "running"
                self._persist(job)
            result = runner.execute()
            self.app.update(result, force=True)
            scored = score_trial(fixture, result)
            with self.lock:
                trial.update(status=result["status"], **scored)
        except Exception as error:
            with self.lock:
                trial.update(status="failed", error="试验失败（" + type(error).__name__ + "）；未重试整次运行。")
            if runner:
                result = runner.snapshot()
                result.update(status="failed", finished_at=now())
                try:
                    self.app.update(result, force=True)
                except Exception:
                    pass
            scored = score_trial(fixture, result)
            with self.lock:
                trial.update(scored)
        finally:
            if meter:
                try:
                    usage = meter.close()
                    with self.lock:
                        trial["metrics"].update(estimated_cny=usage["estimated_cny"],
                            reserved_unknown_cny=usage["reserved_unknown_cny"], model_calls=usage["model_calls"],
                            usage_complete=usage["usage_complete"])
                except Exception:
                    self.app.integrations.budget_error = "比较实验费用结算失败，保留原费用预占并停止后续付费任务。"
                    with self.lock:
                        trial["metrics"].update(reserved_unknown_cny=limits["per_trial_budget_cny"], usage_complete=False)
            else:
                # A constructor can reserve the shared allowance and then
                # fail persisting its per-run meter. Never present that as 0.
                ledger = self.app.integrations.ledger.get("jobs", {}).get(trial["run_id"], {})
                if ledger:
                    with self.lock:
                        trial["metrics"].update(estimated_cny=ledger.get("estimated_cny", 0),
                            reserved_unknown_cny=ledger.get("reserved_unknown_cny", 0),
                            usage_complete=False)
            if registered:
                with self.app.lock:
                    self.app.active -= 1
                    self.app.active_runners.pop(trial["run_id"], None)
                    self.app.checkpoint_times.pop(trial["run_id"], None)
                    self.app.checkpoint_manifest.discard(trial["run_id"])
            with self.lock:
                self.current_runner = None
                trial["finished_at"] = now()
                self._persist(job)
