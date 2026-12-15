"""Evidence-bounded threat-intelligence extraction from unstructured reports.

Rules extract indicators with character offsets. An optional proposer (for
example a language model) may suggest further entities such as malware or actor
names, but the host keeps a proposal only when its value validates for its type
and appears verbatim in the (refanged) source text. Rejected proposals are kept
with a reason. Nothing here asserts that an indicator is malicious.
"""
import hashlib
import ipaddress
import re

MAX_TEXT = 64 * 1024
MAX_ENTITIES = 400
FILE_SUFFIXES = {"exe", "dll", "sys", "txt", "log", "json", "xml", "py", "js", "ps1", "bat", "zip",
                 "rar", "doc", "docx", "pdf", "png", "jpg", "html", "htm", "php", "cfg", "ini", "dat"}
DEFANG = (("[.]", "."), ("(.)", "."), ("[dot]", "."), ("[:]", ":"), ("hxxps", "https"), ("hxxp", "http"))
PATTERNS = (
    ("url", re.compile(r"\bhttps?://[^\s\"'<>，。；）)]+", re.I)),
    ("cve", re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)),
    ("attack_technique", re.compile(r"\bT[01]\d{3}(?:\.\d{3})?\b")),
    ("sha256", re.compile(r"\b[a-fA-F0-9]{64}\b")),
    ("sha1", re.compile(r"\b[a-fA-F0-9]{40}\b")),
    ("md5", re.compile(r"\b[a-fA-F0-9]{32}\b")),
    ("ipv4", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
    ("domain", re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.I)),
)
PROPOSABLE = {"ipv4", "domain", "url", "md5", "sha1", "sha256", "cve", "attack_technique",
              "malware", "threat_actor", "tool", "vulnerability_name"}


def refang(text):
    """Return refanged text plus a map from refanged index to original index."""
    out, origin, i = [], [], 0
    lowered = text.lower()
    while i < len(text):
        for needle, replacement in DEFANG:
            if lowered.startswith(needle, i):
                for ch in replacement:
                    out.append(ch)
                    origin.append(i)
                i += len(needle)
                break
        else:
            out.append(text[i])
            origin.append(i)
            i += 1
    origin.append(len(text))
    return "".join(out), origin


def _valid(kind, value):
    if kind == "ipv4":
        try:
            return ipaddress.IPv4Address(value) is not None
        except ValueError:
            return False
    if kind == "domain":
        return value.rsplit(".", 1)[-1].lower() not in FILE_SUFFIXES and not re.fullmatch(r"[\d.]+", value)
    if kind in ("md5", "sha1", "sha256"):
        return len(set(value.lower())) > 4
    if kind in ("url", "cve", "attack_technique"):
        return True
    return kind in PROPOSABLE and 2 <= len(value) <= 80


def _normalize(kind, value):
    if kind in ("domain", "md5", "sha1", "sha256"):
        return value.lower()
    if kind == "cve":
        return value.upper()
    return value


def extract(text, proposer=None):
    if not isinstance(text, str) or not text.strip():
        raise ValueError("请提供非空情报文本")
    if len(text.encode("utf-8")) > MAX_TEXT:
        raise ValueError("单份情报最多 64 KiB")
    clean, origin = refang(text)
    taken, entities = [], []

    def overlaps(start, end):
        return any(start < e and s < end for s, e in taken)

    for kind, pattern in PATTERNS:
        for match in pattern.finditer(clean):
            start, end = match.span()
            value = match.group(0).rstrip(".,;:")
            end = start + len(value)
            if overlaps(start, end) or not _valid(kind, value):
                continue
            taken.append((start, end))
            entities.append({"type": kind, "value": _normalize(kind, value),
                             "start": origin[start], "end": origin[end],
                             "defanged": text[origin[start]:origin[end]] != value, "method": "rule"})
    accepted_keys = {(e["type"], e["value"]) for e in entities}
    rejected = []
    if proposer is not None:
        try:
            proposals = proposer(text)
        except Exception as exc:
            proposals = []
            rejected.append({"type": None, "value": None, "reason": "提议器失败：" + type(exc).__name__})
        if not isinstance(proposals, list):
            rejected.append({"type": None, "value": None, "reason": "提议器返回格式无效"})
            proposals = []
        for item in proposals[:MAX_ENTITIES]:
            kind = item.get("type") if isinstance(item, dict) else None
            value = item.get("value") if isinstance(item, dict) else None
            if kind not in PROPOSABLE or not isinstance(value, str) or not value.strip():
                rejected.append({"type": kind, "value": value, "reason": "类型或取值不受支持"})
                continue
            value = value.strip()
            if not _valid(kind, value):
                rejected.append({"type": kind, "value": value, "reason": "取值未通过该类型校验"})
                continue
            position = clean.lower().find(value.lower())
            if position < 0:
                rejected.append({"type": kind, "value": value, "reason": "原文中找不到该字符串"})
                continue
            key = (kind, _normalize(kind, value))
            if key in accepted_keys:
                continue
            accepted_keys.add(key)
            entities.append({"type": kind, "value": key[1], "start": origin[position],
                             "end": origin[position + len(value)], "defanged": False,
                             "method": "proposer_verified"})
    entities.sort(key=lambda e: e["start"])
    return {"entities": entities[:MAX_ENTITIES], "rejected": rejected,
            "text_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
            "counts": {kind: sum(e["type"] == kind for e in entities) for kind in sorted({e["type"] for e in entities})}}
