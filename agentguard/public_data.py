"""Pinned, read-only public Windows captures and verifiable record provenance.

Only logs are parsed. Strings inside events or upstream metadata are evidence,
never commands. Replay order changes delivery timing, not source event fields.
"""
import gzip
import hashlib
from importlib import resources
import io
import json
import re
import zipfile

from .windows_events import normalize, xml_events


PINNED_MANIFEST_SHA256 = "2a599f7f80911d923b7e8da2a818aa15ec450dfdae8f3833efef9f50be3a06c2"
EXTENSION_MANIFEST_SHA256 = "5577ac6fd431631aedfe40a4424b69b10595dd8696c727ca77bf697eda27db6e"
MAX_SOURCE_BYTES = 16 * 1024 * 1024
MAX_EXPANDED_SOURCE_BYTES = 96 * 1024 * 1024
_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,63}\Z")


def _sha(value):
    return hashlib.sha256(value).hexdigest()


def canonical_bytes(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def _read(name):
    # Names originate exclusively in the pinned manifest, never request paths.
    if not isinstance(name, str) or name.startswith("/") or ".." in name.split("/"):
        raise ValueError("公开数据资源路径无效")
    # Python 3.9's zipfile.Path accepts one child per joinpath call.
    return resources.files("agentguard").joinpath("public_datasets").joinpath(name).read_bytes()


def _manifest(name="manifest.json", expected=PINNED_MANIFEST_SHA256):
    raw = _read(name)
    if _sha(raw) != expected:
        raise ValueError("公开数据来源清单摘要不一致，已停止投递")
    manifest = json.loads(raw)
    for item in manifest["metadata_resources"]:
        value = _read(item["resource"])
        if len(value) != item["bytes"] or _sha(value) != item["sha256"]:
            raise ValueError("公开日志许可或上游元数据摘要不一致")
    return manifest


def catalog():
    """Public metadata only. load_dataset verifies source bytes before use."""
    manifest = _manifest()
    rows = []
    extension = _manifest("manifest-v018.json", EXTENSION_MANIFEST_SHA256)
    for source, pin in ((manifest, PINNED_MANIFEST_SHA256), (extension, EXTENSION_MANIFEST_SHA256)):
        for item in source["datasets"]:
            row = dict(item)
            row["manifest_sha256"] = pin
            rows.append(row)
    if len({row["id"] for row in rows}) != len(rows):
        raise ValueError("Duplicate pinned dataset identity")
    return {"schema_version": 1, "datasets": rows,
            "scope": manifest["scope"], "manifest_sha256": PINNED_MANIFEST_SHA256,
            "extension_manifest_sha256": EXTENSION_MANIFEST_SHA256}


def _source(row):
    source = row["source"]
    # The additional signed capture is larger; compressed reads remain capped.
    # This is never a caller-selected decompression limit.
    limit = MAX_EXPANDED_SOURCE_BYTES if row.get("manifest_sha256") == EXTENSION_MANIFEST_SHA256 else MAX_SOURCE_BYTES
    packed = _read(source["resource"])
    if len(packed) > MAX_SOURCE_BYTES or _sha(packed) != source["resource_sha256"]:
        raise ValueError("公开数据原始压缩包摘要不一致")
    if source["compression"] == "gzip":
        with gzip.GzipFile(fileobj=io.BytesIO(packed)) as reader:
            raw = reader.read(limit + 1)
    elif source["compression"] == "zip":
        with zipfile.ZipFile(io.BytesIO(packed)) as archive:
            members = archive.infolist()
            if len(members) != 1 or members[0].filename != source["member"]:
                raise ValueError("公开日志压缩包成员不一致")
            info = members[0]
            if info.file_size > limit or info.flag_bits & 1 or info.is_dir():
                raise ValueError("公开日志压缩包成员超限或不可读取")
            with archive.open(info) as reader:
                raw = reader.read(limit + 1)
    else:
        raise ValueError("不支持的公开日志压缩格式")
    if len(raw) > limit or len(raw) != source["bytes"] or _sha(raw) != source["sha256"]:
        raise ValueError("公开日志原文件摘要不一致")
    return raw


def _source_records(raw, format_name):
    """Yield 1-based source record, exact byte range and bytes (without newline)."""
    if format_name == "windows_xml":
        for index, match in enumerate(re.finditer(rb"<Event(?=[\s>])[^>]*>.*?</Event\s*>", raw, re.S), 1):
            yield index, match.start(), match.end(), match.group()
    elif format_name == "otrf_jsonl":
        offset, index = 0, 0
        for line in raw.splitlines(keepends=True):
            record = line.rstrip(b"\r\n")
            if record.strip():
                index += 1
                yield index, offset, offset + len(record), record
            offset += len(line)
    else:
        raise ValueError("不支持的公开日志格式")


def _event(raw, format_name):
    if format_name == "windows_xml":
        result, _ = xml_events(raw.decode("utf-8"))
        return json.loads(result)
    obj = json.loads(raw)
    if not isinstance(obj, dict) or obj.get("Channel") != "Microsoft-Windows-Sysmon/Operational":
        raise ValueError("OTRF 选取记录必须为有明确 UTC 时间的 Sysmon 日志")
    utc = obj.get("UtcTime", "")
    if not isinstance(utc, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d{1,9})?", utc):
        raise ValueError("OTRF 记录缺少明确 UtcTime，未猜测本地时区")
    header = {"EventID", "SourceName", "Hostname", "Channel", "Message", "RecordNumber", "EventRecordID"}
    fields = {key: value for key, value in obj.items() if key not in header
              and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,79}", key)
              and (value is None or type(value) in (str, int, bool))}
    event = {"EventID": obj["EventID"], "Provider_Name": obj["SourceName"],
             "Computer": obj["Hostname"], "Channel": obj["Channel"],
             "TimeCreated": utc.replace(" ", "T", 1) + "Z",
             "Message": obj.get("Message", ""), "EventData": fields}
    record_id = obj.get("EventRecordID", obj.get("RecordNumber"))
    if record_id is not None:
        event["EventRecordID"] = record_id
    return event


def load_dataset(dataset_id):
    """Recompute raw hashes, byte ranges, normalization and selected event digest.

    A changed archive, manifest or normalized record fails closed. Original whole
    files are bundled in compressed form, allowing independent source validation.
    """
    if not isinstance(dataset_id, str) or not _ID.fullmatch(dataset_id):
        raise ValueError("公开数据集标识无效")
    row = next((x for x in catalog()["datasets"] if x["id"] == dataset_id), None)
    if row is None:
        raise ValueError("没有找到该公开数据集")
    raw = _source(row)
    selected = set(row["selection"]["source_records"])
    records, count = [], 0
    for number, start, end, record_raw in _source_records(raw, row["source"]["format"]):
        count = number
        if number not in selected:
            continue
        event = _event(record_raw, row["source"]["format"])
        normalize(event)  # Same bounded schema enforced by native source ingestion.
        origin = {"dataset_id": row["id"], "provider": row["provider"],
                  "source_url": row["source_url"], "commit": row["commit"],
                  "license": row["license"], "manifest_sha256": row["manifest_sha256"],
                  "source_file": row["source"]["file"], "source_sha256": row["source"]["sha256"],
                  "source_record": number, "source_byte_start": start, "source_byte_end": end,
                  "original_record_sha256": _sha(record_raw), "normalized_sha256": _sha(canonical_bytes(event)),
                  "original_timestamp": event["TimeCreated"],
                  "timestamp_source": "UtcTime (explicit UTC)" if row["source"]["format"] == "otrf_jsonl" else "System.TimeCreated.SystemTime",
                  "original_host": event["Computer"], "capture_kind": "public_controlled_lab",
                  "normalization": row["normalization"]}
        records.append({"event": event, "origin": origin})
    if count != row["source_event_count"] or len(records) != row["event_count"] or len(selected) != len(records):
        raise ValueError("公开日志原记录数量或选取范围不一致")
    digest = _sha(b"\n".join(canonical_bytes(r["event"]) for r in records))
    if digest != row["normalized_events_sha256"]:
        raise ValueError("公开日志规范化结果摘要不一致")
    order = row["replay_order"]
    if sorted(order) != list(range(1, len(records) + 1)):
        raise ValueError("公开日志投递计划不是完整记录排列")
    return {"metadata": row, "records": records}
