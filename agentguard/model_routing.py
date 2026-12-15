"""Host-owned, bounded model routing; evidence and model prose are never config.

The catalog is deliberately small. Unknown prices cannot enter paid collaborative
runs. Legacy single-model settings remain usable by the separate classic runner.
"""
from copy import deepcopy

PRICE_DATE = "2026-10-22"
PRICE_URL = "https://www.siliconflow.cn/pricing"
PRICES = {"Qwen/Qwen3.5-35B-A3B": {"input": .4, "output": 3.2},
          "zai-org/GLM-5.3-Flash": {"input": .8, "output": 2.8},
          # Official pricing page's model catalog: status normal, prompt and
          # completion both 0 CNY/M, context 131072, JSON supported. Transport
          # always sends enable_thinking=False to the official endpoint.
          "Qwen/Qwen3-8B": {"input": 0, "output": 0}}
ROLES = {"planner": "任务规划", "log": "认证日志分析", "config": "配置分析",
         "windows": "Windows 事件分析", "process": "进程分析", "network": "网络分析",
         "correlator": "关联分析", "critic": "交叉复核"}
CATALOG = [{"id": name, "label": name.split("/")[-1],
            "input_cny_per_million": rates["input"], "output_cny_per_million": rates["output"],
            "pricing_date": PRICE_DATE,
            "pricing_url": ("https://www.siliconflow.cn/news/ok5ja7brf921kgf1644yyedz"
                            if name.startswith("zai-org/") else PRICE_URL)}
           for name, rates in PRICES.items()]
for _item in CATALOG:
    if _item["id"] == "Qwen/Qwen3-8B":
        _item.update(context_tokens=131072, thinking_enabled=False,
                     note="官方当前免费模型；仍计调用次数与用量，限流和质量需按实际任务验证。")
POLICY_NOTE = ("模型由宿主按用户配置选择，日志和模型输出无权修改模型池、接口或密钥。"
               "调度模式优先遵守角色指定模型；其余按调用阶段的已核价成本选择，复核优先使用不同于分析任务的模型。"
               "调度模型遇到可重试错误时，可在原允许池内换模尝试一次；角色指定模型不会被自动替换。"
               "不保证异构模型一定更准确；单模型池仍是多角色协作。")


def routing_config(settings, *, require_priced=False):
    """Return normalized public fields or fail before any network operation."""
    mode = settings.get("routing_mode", "fixed")
    if mode not in ("fixed", "dispatcher"):
        raise ValueError("模型路由模式只能为 fixed 或 dispatcher")
    roles = settings.get("role_models", {})
    if not isinstance(roles, dict) or len(roles) > len(ROLES):
        raise ValueError("角色模型配置必须是有界对象")
    for role, model in roles.items():
        if role not in ROLES:
            raise ValueError("该角色不允许调用模型或不存在")
        if not isinstance(model, str) or model not in PRICES:
            raise ValueError("角色模型必须使用已核价的允许模型")
    pool = settings.get("model_pool", [])
    if not isinstance(pool, list) or len(pool) > len(PRICES) or any(not isinstance(m, str) or m not in PRICES for m in pool):
        raise ValueError("允许模型池只能包含已核价模型")
    if len(set(pool)) != len(pool):
        raise ValueError("允许模型池不能重复")
    default = settings.get("model", "")
    if not isinstance(default, str):
        raise ValueError("默认模型格式无效")
    active = bool(roles or pool or mode == "dispatcher")
    if (require_priced or active) and default not in PRICES:
        raise ValueError("协作默认模型尚未核价，请选择允许模型")
    effective = list(pool) or list(dict.fromkeys(([default] if default in PRICES else []) + list(roles.values())))
    if active and default not in effective:
        raise ValueError("允许模型池必须包含默认模型")
    if not set(roles.values()) <= set(effective):
        raise ValueError("角色指定模型不在用户允许的模型池内")
    return {"routing_mode": mode, "role_models": deepcopy(roles), "model_pool": effective,
            "default_model": default}


def routing_status(settings):
    try:
        config, error = routing_config(settings, require_priced=True), None
    except ValueError as exc:
        error = str(exc)
        # Invalid persisted configuration must not leak keys or arbitrary extras.
        try:
            config = routing_config(settings)
        except ValueError:
            config = {"routing_mode": "fixed", "role_models": {}, "model_pool": [],
                      "default_model": settings.get("model", "") if isinstance(settings.get("model"), str) else ""}
    return {"roles": [{"id": role, "label": label} for role, label in ROLES.items()],
            "modes": ["fixed", "dispatcher"], "allowed_models": list(PRICES),
            "catalog": deepcopy(CATALOG), "config": config, "valid": error is None,
            "error": error, "policy_note": POLICY_NOTE}


def select_model(settings, role, *, response_kind="findings", task=None, review_cycle=0, candidate_models=()):
    """Select using host role/stage metadata only, never task goals/evidence text."""
    official = str(settings.get("base_url", "")).rstrip("/") == "https://api.siliconflow.cn/v1"
    config = routing_config(settings, require_priced=official or callable(settings.get("_call_observer")))
    if role not in ROLES:
        raise ValueError("该角色不允许模型路由")
    task = task or {}
    if response_kind == "plan":
        stage = "planning"
    elif response_kind == "review":
        stage = "followup_review" if review_cycle else "cross_review"
    elif task.get("action") == "relationship_recheck" or task.get("followup_round"):
        stage = "followup_analysis"
    else:
        stage = "supplement_analysis" if task.get("round", 0) else "analysis"
    pool, mode = config["model_pool"], config["routing_mode"]
    if role in config["role_models"]:
        model, source, reason = config["role_models"][role], "role_override", "采用用户为该角色指定的已核价模型"
    elif mode == "fixed":
        model, source, reason = config["default_model"], "default", "该角色继承用户配置的默认模型"
    else:
        source = "host_dispatcher"
        alternatives = [m for m in pool if m not in set(candidate_models)]
        if role == "critic" and candidate_models and alternatives:
            model = min(alternatives, key=lambda m: (PRICES[m]["output"], PRICES[m]["input"], m))
            reason = "宿主从允许模型池选择与本轮分析任务不同的模型进行交叉复核"
        elif stage == "analysis" and role != "correlator":
            model = min(pool, key=lambda m: (PRICES[m]["input"], PRICES[m]["output"], m))
            reason = "宿主按输入单价选择允许模型池内的初始分析模型"
        else:
            model = min(pool, key=lambda m: (PRICES[m]["output"], PRICES[m]["input"], m))
            reason = "宿主按输出单价选择允许模型池内的规划、补证或复核模型"
            if role == "critic" and candidate_models and not alternatives:
                reason += "；本轮分析已使用池内全部模型，无法保证异构复核"
    return model, {"mode": mode, "source": source, "reason": reason, "role": role,
                   "stage": stage, "pool": list(pool)}


def retry_model(settings, role, model, selection, error_code):
    """Use the existing second attempt, never add a call or escape a role pin."""
    config = routing_config(settings, require_priced=selection.get("mode") == "dispatcher")
    alternatives = [m for m in config["model_pool"] if m != model]
    if config["routing_mode"] != "dispatcher" or role in config["role_models"] or not alternatives:
        return model, deepcopy(selection)
    direction = "input" if selection["stage"] == "analysis" and role != "correlator" else "output"
    replacement = min(alternatives, key=lambda m: (PRICES[m][direction], m))
    return replacement, {**deepcopy(selection), "source": "host_dispatcher_fallback",
        "reason": "原调度模型调用失败（%s）；宿主在原允许池内换模执行唯一一次重试，不增加调用预算" % str(error_code)[:60],
        "previous_model": model, "fallback_error_code": str(error_code)[:60],
        "pool": list(config["model_pool"])}
