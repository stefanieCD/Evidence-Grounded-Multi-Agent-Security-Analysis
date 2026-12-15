"""Bounded evaluator for our pinned Sigma subset, not a general Sigma backend.

Only the bundled 17 rules are accepted. Missing fields use three-valued logic,
including negated filters: an absent filter field never means 'filter false'.
Rule text and author attribution come from the unmodified SigmaHQ originals.
"""
from functools import lru_cache
from importlib import resources
import json
import re


@lru_cache(maxsize=1)
def _catalog():
    catalog = json.loads(resources.files("agentguard").joinpath("data/sigma_rules.json").read_text(encoding="utf-8"))
    extra = resources.files("agentguard").joinpath("data/sigma_windows_rules.json")
    if extra.is_file():
        catalog["rules"].extend(json.loads(extra.read_text(encoding="utf-8"))["rules"])
    return catalog


def rules():
    return json.loads(json.dumps(_catalog()["rules"]))


def _and(values):
    values = list(values)
    return False if False in values else (None if None in values else True)


def _or(values):
    values = list(values)
    return True if True in values else (None if None in values else False)


@lru_cache(maxsize=256)
def _pattern(pattern, mode):
    # Only fixed upstream literals are compiled; no rule-supplied regex/eval.
    pieces, index = [], 0
    while index < len(pattern):
        char = pattern[index]
        if char == "\\" and index + 1 < len(pattern) and pattern[index + 1] in "\\*?":
            index += 1
            pieces.append(re.escape(pattern[index]))
        else:
            pieces.append(".*" if char == "*" else "." if char == "?" else re.escape(char))
        index += 1
    escaped = "".join(pieces)
    if mode in ("exact", "startswith"):
        escaped = "^" + escaped
    if mode in ("exact", "endswith"):
        escaped += "$"
    return re.compile(escaped, re.IGNORECASE | re.DOTALL)


def _value(actual, expected, mode):
    if isinstance(expected, str):
        return isinstance(actual, str) and bool(_pattern(expected, mode).search(actual))
    return type(actual) is type(expected) and actual == expected


def _selector(selector, record):
    if isinstance(selector, list):
        if all(isinstance(v, dict) for v in selector):
            return _or(_selector(v, record) for v in selector)
        if not all(isinstance(v, str) for v in selector):
            raise ValueError("不支持的 Sigma 关键字选择器")
        return _or(_value(record.get("message", ""), v, "contains") for v in selector)
    if not isinstance(selector, dict):
        raise ValueError("不支持的 Sigma 选择器")
    outcomes = []
    for key, expected in selector.items():
        parts = key.split("|")
        if len(parts) > 3 or (len(parts) >= 2 and parts[1] not in ("contains", "startswith", "endswith")) or (len(parts) == 3 and parts[2] != "all"):
            raise ValueError("不支持的 Sigma 修饰符")
        field, mode = parts[0], parts[1] if len(parts) >= 2 else "exact"
        if field not in record["fields"] or record["fields"][field] is None:
            outcomes.append(None)
            continue
        values = expected if isinstance(expected, list) else [expected]
        reducer = _and if len(parts) == 3 else _or
        outcomes.append(reducer(_value(record["fields"][field], value, mode) for value in values))
    return _and(outcomes)


def _condition(condition, selectors):
    """Recursive-descent boolean grammar; fixed catalog only, never eval."""
    tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]*\*?|1|[()]", condition)
    if "".join(tokens) != re.sub(r"\s+", "", condition) or len(tokens) > 200:
        raise ValueError("不支持的 Sigma 条件字符")
    position = 0
    def atom():
        nonlocal position
        if position >= len(tokens):
            raise ValueError("Sigma 条件不完整")
        token = tokens[position]
        position += 1
        if token == "not":
            value = atom()
            return None if value is None else not value
        if token == "(":
            value = expression()
            if position >= len(tokens) or tokens[position] != ")":
                raise ValueError("Sigma 条件括号不匹配")
            position += 1
            return value
        if token in ("1", "all"):
            if position + 1 >= len(tokens) or tokens[position] != "of":
                raise ValueError("Sigma of 条件不完整")
            pattern = tokens[position + 1]
            position += 2
            values = [v for k, v in selectors.items() if k.startswith(pattern[:-1])] if pattern.endswith("*") else [selectors[pattern]] if pattern in selectors else []
            if not values:
                raise ValueError("Sigma 条件未引用任何选择器")
            return _and(values) if token == "all" else _or(values)
        if token not in selectors:
            raise ValueError("未知 Sigma 选择器")
        return selectors[token]
    def conjunction():
        nonlocal position
        values = [atom()]
        while position < len(tokens) and tokens[position] == "and":
            position += 1
            values.append(atom())
        return _and(values)
    def expression():
        nonlocal position
        values = [conjunction()]
        while position < len(tokens) and tokens[position] == "or":
            position += 1
            values.append(conjunction())
        return _or(values)
    result = expression()
    if position != len(tokens):
        raise ValueError("Sigma 条件存在多余标记")
    return result


def evaluate(rule, record):
    """Return true/false/unknown. Caller must also check logsource eligibility."""
    source = rule["logsource"]
    if any(str(record.get(k, "")).casefold() != str(v).casefold()
           for k, v in source.items() if k in ("product", "service", "category")):
        return None
    selectors = {key: _selector(value, record) for key, value in rule["detection"].items()
                 if key not in ("condition", "timeframe")}
    return _condition(rule["detection"]["condition"], selectors)


def detect(records, cancel=None):
    findings, coverage = [], []
    for rule in rules():
        matched, decidable, eligible, unknown = [], 0, 0, 0
        for record in records:
            if cancel and cancel():
                raise InterruptedError("用户取消检测")
            source = rule["logsource"]
            if any(str(record.get(k, "")).casefold() != str(v).casefold()
                   for k, v in source.items() if k in ("product", "service", "category")):
                continue
            eligible += 1
            result = evaluate(rule, record)
            if result is None:
                unknown += 1
            else:
                decidable += 1
            if result is True:
                matched.append(record)
        maps = []
        for selector in rule["detection"].values():
            if isinstance(selector, dict):
                maps.append(selector)
            elif isinstance(selector, list):
                maps.extend(value for value in selector if isinstance(value, dict))
        required = sorted({key.split("|")[0] for selector in maps for key in selector})
        coverage.append({"id": rule["id"], "title": rule["title_zh"],
                         "status": "checked" if decidable else "not_available",
                         "eligible_records": eligible, "decidable_records": decidable,
                         "unknown_records": unknown, "match_count": len(matched),
                         "required_fields": required, "source_url": rule["source_url"]})
        if matched:
            findings.append({"id": "SIG-" + rule["id"], "rule_id": rule["id"],
                             "title": rule["title_zh"], "original_title": rule["title"],
                             "severity": rule.get("level", "informational"), "source": "sigma",
                             "source_url": rule["source_url"], "license": rule["license"],
                             "author": rule.get("author", "SigmaHQ contributors"),
                             "description": rule.get("description", ""),
                             "falsepositives": rule.get("falsepositives", []), "tags": rule.get("tags", []),
                             "evidence_ids": [r["id"] for r in matched],
                             "line_ids": [r["line"] for r in matched], "match_count": len(matched),
                             "scope": "固定 SigmaHQ 子集的本地模式匹配；需要结合业务核查，命中不等于入侵。"})
    return findings, coverage
