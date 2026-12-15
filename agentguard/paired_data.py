"""Immutable excerpts from independently collected, genuinely paired public logs.

No timestamp or endpoint rewriting. Bundled export lines prove local conversion;
the fetch helper separately verifies their offsets against whole upstream gzip files.
"""
import copy
import gzip
import hashlib
from importlib import resources
import io
import json
import re
from datetime import datetime, timezone

from .windows_events import xml_events, normalize

PINNED_MANIFEST_SHA256 = '375b92fc728db40798910de06916aee3623bc40e166432f4d49bcb31011dd882'
MAX_RESOURCE_BYTES = 4 * 1024 * 1024
_ID = re.compile(r'[a-z0-9][a-z0-9-]{0,63}\Z')


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical_bytes(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def _read(name):
    if not isinstance(name, str) or name.startswith('/') or '..' in name.split('/') or '\\' in name:
        raise ValueError('配套数据资源路径无效')
    path = resources.files('agentguard').joinpath('public_paired')
    for part in name.split('/'):
        path = path.joinpath(part)
    with path.open('rb') as reader:
        raw = reader.read(MAX_RESOURCE_BYTES + 1)
    if len(raw) > MAX_RESOURCE_BYTES:
        raise ValueError('配套数据资源超出大小限制')
    return raw


def _manifest():
    raw = _read('manifest.json')
    if _sha(raw) != PINNED_MANIFEST_SHA256:
        raise ValueError('配套数据清单摘要不一致，已停止投递')
    manifest = json.loads(raw)
    for spec in manifest['metadata_resources']:
        data = _read(spec['resource'])
        if len(data) != spec['bytes'] or _sha(data) != spec['sha256']:
            raise ValueError('配套数据许可或来源说明摘要不一致')
    return manifest


def catalog():
    manifest = _manifest()
    rows = []
    for item in manifest['datasets']:
        row = copy.deepcopy(item)
        row['manifest_sha256'] = PINNED_MANIFEST_SHA256
        row['event_count'] = row['counts']['windows']
        row['source_urls'] = row['provenance']['source_urls']
        row['normalization'] = row['provenance']['extraction']
        rows.append(row)
    return {'schema_version': 1, 'datasets': rows, 'scope': manifest['scope'],
            'manifest_sha256': PINNED_MANIFEST_SHA256}


def _records(metadata, kind):
    spec = metadata['excerpts'][kind]
    packed = _read(spec['resource'])
    if len(packed) != spec['compressed_bytes'] or _sha(packed) != spec['compressed_sha256']:
        raise ValueError('配套数据摘录压缩包摘要不一致')
    with gzip.GzipFile(fileobj=io.BytesIO(packed)) as reader:
        raw = reader.read(MAX_RESOURCE_BYTES + 1)
    if len(raw) > MAX_RESOURCE_BYTES or len(raw) != spec['bytes'] or _sha(raw) != spec['sha256']:
        raise ValueError('配套数据摘录原文摘要不一致')
    lines = raw.splitlines()
    if len(lines) != metadata['counts'][kind] or len(lines) != len(metadata['records'][kind]):
        raise ValueError('配套数据摘录记录数量不一致')
    for line, position in zip(lines, metadata['records'][kind]):
        if _sha(line) != position['original_record_sha256']:
            raise ValueError('配套数据原始导出行摘要不一致')
        if position['source_byte_end'] - position['source_byte_start'] != len(line):
            raise ValueError('配套数据原始导出行坐标不一致')
        obj = json.loads(line)
        result = obj.get('result', {})
        text = result.get('_raw')
        if not isinstance(text, str) or _sha(text.encode()) != position['raw_sha256']:
            raise ValueError('配套数据传感器原文摘要不一致')
        yield text, result, position


def _stamp(value):
    if not isinstance(value, str):
        raise ValueError('配对记录缺少明确 UTC 时间')
    # FILETIME can carry sub-microsecond precision; raw value remains preserved.
    value = re.sub(r'(\.\d{6})\d{1,3}(?=Z|[+-]\d{2}:\d{2}$)', r'\1', value)
    dt = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if dt.tzinfo is None:
        raise ValueError('配对记录时间缺少时区')
    return dt.timestamp()


def _pair(windows, traffic):
    event = windows['event']; fields = event['EventData']; flow = json.loads(traffic['raw'])
    if str(event['EventID']) != '3' or fields.get('Protocol', '').lower() != 'tcp':
        raise ValueError('配对 Windows 证据必须为原始 Sysmon TCP 网络事件')
    wt = (fields['SourceIp'], int(fields['SourcePort']), fields['DestinationIp'], int(fields['DestinationPort']))
    tt = (flow['src_ip'], int(flow['src_port']), flow['dest_ip'], int(flow['dest_port']))
    if wt != tt and wt != (tt[2], tt[3], tt[0], tt[1]):
        raise ValueError('独立传感器原始五元组不匹配')
    delta = abs(_stamp(event['TimeCreated']) - _stamp(flow['timestamp']))
    if delta > 120:
        raise ValueError('独立传感器原始时间差超出 120 秒，未校时拼接')
    return round(delta, 6)


def load_dataset(dataset_id):
    if not isinstance(dataset_id, str) or not _ID.fullmatch(dataset_id):
        raise ValueError('配套数据集标识无效')
    metadata = next((x for x in catalog()['datasets'] if x['id'] == dataset_id), None)
    if metadata is None:
        raise ValueError('没有找到该配套公开数据集')
    manifest = _manifest()
    loaded = {'metadata': metadata, 'windows': [], 'traffic': [], 'rounds': copy.deepcopy(metadata['rounds'])}
    for kind in ('windows', 'traffic'):
        source = manifest['sources'][kind]
        for text, result, position in _records(metadata, kind):
            expected = 'XmlWinEventLog:Microsoft-Windows-Sysmon/Operational' if kind == 'windows' else 'stream:tcp'
            if result.get('sourcetype') != expected:
                raise ValueError('配套数据原始传感器来源不一致')
            origin = {'dataset_id': dataset_id, 'provider': metadata['provider'],
                      'paired_capture': True, 'source_url': source['source_url'],
                      'source_file': source['file'], 'source_sha256': source['sha256'],
                      'source_compressed_sha256': source['compressed_sha256'],
                      'source_record': position['source_record'],
                      'source_byte_start': position['source_byte_start'],
                      'source_byte_end': position['source_byte_end'],
                      'original_record_sha256': position['original_record_sha256'],
                      'raw_sha256': position['raw_sha256'], 'license': metadata['license'],
                      'commit': manifest['commit'], 'manifest_sha256': PINNED_MANIFEST_SHA256,
                      'capture_kind': 'public_controlled_lab', 'sensor': expected,
                      'normalization': metadata['normalization'], 'timestamp_modified': False,
                      'verification_scope': 'bundled_exact_export_excerpt; whole_source_verified_by_fetch_helper'}
            if kind == 'windows':
                encoded, _ = xml_events(text)
                if '\n' in encoded:
                    raise ValueError('每条 Sysmon 原文应仅含一个 Event')
                event = json.loads(encoded)
                normalize(event)
                origin.update(original_timestamp=event['TimeCreated'],
                              timestamp_source='System.TimeCreated.SystemTime',
                              original_host=event['Computer'], normalized_sha256=_sha(canonical_bytes(event)))
                loaded[kind].append({'event': event, 'origin': origin})
            else:
                obj = json.loads(text)
                if not isinstance(obj, dict) or not all(k in obj for k in ('timestamp','endtime','src_ip','src_port','dest_ip','dest_port')):
                    raise ValueError('原始 Stream TCP 记录缺少连接和时间字段')
                _stamp(obj['timestamp']); _stamp(obj['endtime'])
                origin.update(original_timestamp=obj['timestamp'], timestamp_source='Stream.timestamp',
                              original_endtime=obj['endtime'], independent_of_windows=True)
                loaded[kind].append({'raw': text, 'origin': origin})
    for kind in ('windows', 'traffic'):
        chosen = [i for r in loaded['rounds'] for i in r[kind + '_indices']]
        if sorted(chosen) != list(range(1, len(loaded[kind]) + 1)):
            raise ValueError('配套数据分轮计划必须恰好投递每条原文一次')
    process_ids = set()
    loaded['pair_validation'] = []
    for pair in metadata['pairs']:
        wi, ti = pair['windows_index'] - 1, pair['traffic_index'] - 1
        delta = _pair(loaded['windows'][wi], loaded['traffic'][ti])
        loaded['pair_validation'].append({**pair, 'original_time_delta_seconds': delta})
        process_ids.add(loaded['windows'][wi]['event']['EventData']['ProcessGuid'])
    if len(process_ids) != 1:
        raise ValueError('跨轮配套样本不是同一个原始进程实例')
    loaded['records'] = loaded['windows']  # SourceManager-compatible record alias.
    return loaded
