"""Thread-safe per-run metering backed by the existing cumulative CNY ledger.

Only metadata is persisted here, never prompts, evidence, response text, or keys.
Prices verified at https://www.siliconflow.cn/pricing on 2026-10-22. The
transport caps requests below 100 KB, within Qwen's <128k input price tier.
"""
import math
import threading
import uuid
from copy import deepcopy

from .model import ModelError
from .model_routing import PRICES, PRICE_DATE, PRICE_URL, routing_config


def api_available(settings):
    try:
        routing_config(settings, require_priced=True)
    except ValueError:
        return False
    return (settings.get("base_url", "").rstrip("/") == "https://api.siliconflow.cn/v1"
            and settings.get("model") in PRICES and bool(settings.get("api_key")))


class RunBudget:
    def __init__(self, manager, run_id, settings, limit=1, max_calls=12, *, extended_comparison=False):
        if not api_available(settings):
            raise ValueError("自主协作的费用控制暂支持 SiliconFlow 官方接口、已核价模型及已保存密钥")
        if isinstance(limit, bool) or not isinstance(limit, (int, float)) or not math.isfinite(limit) or not 0 < limit <= 5:
            raise ValueError("单次 API 预算须大于 0 且不超过 5 元")
        if type(extended_comparison) is not bool:
            raise ValueError("受控比较预算标志必须来自可信协议")
        ceiling = 24 if extended_comparison else 16
        if type(max_calls) is not int or not 3 <= max_calls <= ceiling:
            raise ValueError("单次最多调用次数须为 3–%d 的整数" % ceiling)
        self.manager, self.run_id, self.model = manager, run_id, settings["model"]
        self.allowed_models = tuple(routing_config(settings, require_priced=True)["model_pool"])
        self.limit, self.max_calls = float(limit), max_calls
        self.lock, self.calls, self.closed = threading.RLock(), [], False
        self.path = manager.budget_path.parent / "runtime-budgets" / (run_id + ".json")
        # Reserve the entire per-run allowance atomically against AgentDojo and
        # other workbench runs. A process crash retains that allowance.
        with manager.lock:
            if manager.budget_error:
                raise ValueError(manager.budget_error)
            if run_id in manager.ledger["jobs"]:
                raise ValueError("该运行的费用预占已存在")
            if self.limit > manager.budget()["remaining_cny"]:
                raise ValueError("本次预算超过累计 20 元限制的剩余额度")
            updated = deepcopy(manager.ledger)
            updated["jobs"][run_id] = {"estimated_cny": 0, "reserved_unknown_cny": self.limit,
                "state": "reserved", "kind": "multi_agent", "model": self.model,
                "allowed_models": list(self.allowed_models)}
            manager.writer(manager.budget_path, updated)
            manager.ledger = updated
        self._persist()

    def summary(self):
        with self.lock:
            known = sum(row["known"] for row in self.calls)
            unknown = sum(row["unknown"] for row in self.calls)
            attempted = [row for row in self.calls if row.get("http_attempted")]
            by_model = {}
            for model in dict.fromkeys(row["model"] for row in self.calls):
                rows = [row for row in self.calls if row["model"] == model]
                by_model[model] = {"model_calls": sum(row.get("http_attempted", False) for row in rows),
                    "reservations": len(rows), "estimated_cny": round(sum(row["known"] for row in rows), 8),
                    "reserved_unknown_cny": round(sum(row["unknown"] for row in rows), 8),
                    "usage_complete": all(row.get("complete", False) for row in rows),
                    "input_tokens": sum(row.get("input_tokens", 0) for row in rows),
                    "output_tokens": sum(row.get("output_tokens", 0) for row in rows),
                    "input_cny_per_million": PRICES[model]["input"],
                    "output_cny_per_million": PRICES[model]["output"]}
            return {"budget_cny": self.limit, "estimated_cny": round(known, 8),
                "reserved_unknown_cny": round(unknown, 8),
                "remaining_cny": round(max(0, self.limit-known-unknown), 8),
                "model_calls": len(attempted), "reservations": len(self.calls),
                "usage_complete": all(row.get("complete", False) for row in self.calls),
                "by_model": by_model,
                "pricing_date": PRICE_DATE, "pricing_url": PRICE_URL,
                "note": "按已报告 token 估算；未知用量保留预占，最终以服务商账单为准。"}

    def _persist(self):
        self.manager.writer(self.path, {"schema_version": 2, "run_id": self.run_id,
            "model": self.model, "allowed_models": list(self.allowed_models), "calls": self.calls, "summary": self.summary()})

    def __call__(self, stage, data):
        with self.lock:
            if self.closed:
                raise ModelError("运行费用台账已封存", code="budget_closed")
            if stage == "before":
                model = data.get("model_requested")
                if not isinstance(model, str) or model not in self.allowed_models or model not in PRICES:
                    raise ModelError("请求模型不符合费用预占", code="budget_model_mismatch")
                size, maximum = data.get("payload_bytes"), data.get("max_tokens")
                if type(size) is not int or not 0 < size <= 100000 or type(maximum) is not int or not 0 < maximum <= 1600:
                    raise ModelError("调用大小不符合已核价范围", code="budget_input_limit")
                rates = PRICES[model]
                reserve = 2 * ((size + 2048) * rates["input"] + maximum * rates["output"]) / 1_000_000
                if len(self.calls) >= self.max_calls or reserve > self.summary()["remaining_cny"]:
                    raise ModelError("已达到本次调用次数或费用预算，停止发起请求", code="budget_exceeded")
                identifier = uuid.uuid4().hex
                self.calls.append({"id": identifier, "role": str(data.get("role", ""))[:80],
                    "model": model, "input_cny_per_million": rates["input"], "output_cny_per_million": rates["output"],
                    "payload_sha256": data.get("payload_sha256"), "reserved": reserve,
                    "known": 0, "unknown": reserve, "complete": False, "http_attempted": False})
                self._persist()
                return identifier
            if stage != "after":
                raise ModelError("未知费用台账阶段", code="budget_stage")
            row = next((r for r in self.calls if r["id"] == data.get("reservation_id")), None)
            if row is None or row.get("settled"):
                raise ModelError("费用回执不存在或重复", code="budget_receipt")
            usage, rates = data.get("usage") or {}, PRICES[row["model"]]
            cost, complete = 0, True
            for direction in ("input", "output"):
                number = usage.get(direction + "_tokens")
                reported = usage.get(direction + "_reported") is True and type(number) is int and number >= 0
                complete = complete and reported
                if reported:
                    cost += number * rates[direction] / 1_000_000
                    row[direction + "_tokens"] = number if data.get("http_attempted") is True else 0
            attempted = data.get("http_attempted") is True
            row.update(known=cost if attempted else 0, unknown=0 if complete or not attempted else row["reserved"],
                       complete=complete or not attempted, http_attempted=attempted, settled=True,
                       error_code=data.get("error_code"), elapsed_ms=data.get("elapsed_ms"))
            if isinstance(usage.get("model_returned"), str):
                row["model_returned"] = usage["model_returned"][:160]
            self._persist()

    def close(self):
        """Called only after every worker/HTTP operation has returned."""
        with self.lock:
            if self.closed:
                return self.summary()
            summary = self.summary()
            with self.manager.lock:
                updated = deepcopy(self.manager.ledger)
                row = updated["jobs"][self.run_id]
                row.update(estimated_cny=summary["estimated_cny"], reserved_unknown_cny=summary["reserved_unknown_cny"],
                           state="settled" if summary["usage_complete"] else "unknown_usage")
                self.manager.writer(self.manager.budget_path, updated)
                self.manager.ledger = updated
                if summary["estimated_cny"] + summary["reserved_unknown_cny"] > self.limit:
                    self.manager.budget_error = "已报告用量超过单次预占，停止后续付费任务，请核对服务商账单"
            self.closed = True
            self._persist()
            return summary
