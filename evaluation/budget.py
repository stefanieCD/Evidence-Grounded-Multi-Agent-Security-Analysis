"""Persisted call ledger for this explicitly authorized, bounded experiment.

Prices are a dated snapshot, not a live billing API. Unknown usage retains a
conservative reservation. No key or HTTP Authorization header is recorded.
"""
import hashlib
import json
import math
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from agentguard.model import ModelError

PRICES = {
    "Qwen/Qwen3.5-35B-A3B": {"input": 0.4, "output": 3.2},
    "zai-org/GLM-5.3-Flash": {"input": 0.8, "output": 2.8},
}
PRICE_SOURCE = "https://www.siliconflow.cn/pricing"
PRICE_DATE = "2026-10-21"


def save_json(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False), encoding="utf-8")
    temp.replace(path)


class BudgetLedger:
    def __init__(self, directory, limit=20):
        if (isinstance(limit, bool) or not isinstance(limit, (int, float))
                or not math.isfinite(limit) or limit <= 0):
            raise ValueError("预算上限必须为有限正数")
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.path = self.directory / "budget-ledger.json"
        self.lock = threading.Lock()
        self.data = json.loads(self.path.read_text()) if self.path.exists() else {
            "limit_cny": limit, "pricing_url": PRICE_SOURCE, "pricing_date": PRICE_DATE,
            "currency": "CNY", "unit": "per million tokens", "prices": PRICES, "calls": []}
        if self.data["limit_cny"] != limit:
            raise ValueError("本轮已有预算账本，不能在续跑时修改上限")

    def totals(self):
        known = sum(c.get("known_cost_cny", 0) for c in self.data["calls"])
        unknown = sum(c.get("unknown_reserved_cny", c["reserved_cny"]) for c in self.data["calls"])
        return {"limit_cny": self.data["limit_cny"], "estimated_cny": round(known, 8), "reserved_unknown_cny": round(unknown, 8), "remaining_cny": round(self.data["limit_cny"]-known-unknown, 8), "pricing_url": PRICE_SOURCE, "note": "按已核实公开单价与已报告 token 估算，未减缓存优惠；未知用量保留预算预占，不代表实际账单。"}

    def __call__(self, stage, data):
        with self.lock:
            if stage == "before":
                model = data["model_requested"]
                if model not in PRICES:
                    raise ModelError("实验预算未核实该模型价格，停止请求")
                rate = PRICES[model]
                # UTF-8 byte length plus protocol allowance is a conservative
                # input-token bound for these requests. Thinking is disabled.
                reserved = 2 * ((data["payload_bytes"] + 2048) * rate["input"] + data["max_tokens"] * rate["output"]) / 1_000_000
                if reserved > self.totals()["remaining_cny"]:
                    raise ModelError("本轮实验将达到 20 元预算，已停止发起请求")
                cid = uuid.uuid4().hex
                payload = data.pop("payload")
                record = {**data, "id": cid, "started_at": datetime.now(timezone.utc).isoformat(), "reserved_cny": reserved, "unknown_reserved_cny": reserved, "known_cost_cny": 0, "status": "reserved"}
                self.data["calls"].append(record)
                save_json(self.directory / "calls" / (cid + ".json"), {"request": payload, "metadata": record})
                save_json(self.path, self.data)
                return cid
            cid = data["reservation_id"]
            record = next(c for c in self.data["calls"] if c["id"] == cid)
            rate = PRICES[record["model_requested"]]
            usage = data["usage"]
            cost = (usage.get("input_tokens", 0) * rate["input"] + usage.get("output_tokens", 0) * rate["output"]) / 1_000_000
            record.update({k: v for k,v in data.items() if k != "assistant_content"})
            record.update({"known_cost_cny": cost, "unknown_reserved_cny": 0 if usage.get("usage_reported") else record["reserved_cny"], "status": "recorded", "finished_at": datetime.now(timezone.utc).isoformat()})
            transcript = json.loads((self.directory / "calls" / (cid + ".json")).read_text())
            transcript["response"] = data
            save_json(self.directory / "calls" / (cid + ".json"), transcript)
            save_json(self.path, self.data)
