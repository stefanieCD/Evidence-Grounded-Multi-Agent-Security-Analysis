"""Durable, read-only traffic evidence and bounded Sysmon correlation.

The packet bytes stay local. An analysis is an immutable snapshot; newly found
host context creates a revision rather than rewriting evidence used by a run.
"""
import base64
import hashlib
import ipaddress
import json
import os
import re
import shutil
import threading
import time
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .collectors import initial_cursor, read_batch, CollectorError, SourceCursor
from .engine import now
from .security import EventChain, digest, ZERO_HASH
from .sources import SourceError

MAX_RAW = 8 * 1024 * 1024
MAX_STORE = 1024 * 1024 * 1024
KEYS = ('id', 'artifact_type', 'schema_version', 'app_version', 'created_at',
        'filename', 'format', 'raw_sha256', 'raw_bytes', 'result', 'correlations',
        'correlation_coverage', 'parent_id', 'feed_id', 'source', 'status')


def _scope(source_ids, network_scope):
    if (not isinstance(source_ids,list) or not 1<=len(source_ids)<=8 or
        any(not isinstance(v,str) or not re.fullmatch('[a-f0-9]{16}',v) for v in source_ids) or
        len(source_ids)!=len(set(source_ids))):
        raise ValueError('联合关联需明确选择 1—8 个不同的 Windows 日志源')
    if not isinstance(network_scope,str) or not 1<=len(network_scope.strip())<=80 or any(ord(c)<32 for c in network_scope):
        raise ValueError('需提供明确的采集网络名称（最多 80 字符）')
    return {'windows_source_ids':sorted(source_ids),'network_scope':network_scope.strip()}


def _stamp(value):
    try:
        if isinstance(value, (float, int)) and not isinstance(value, bool):
            return float(value)
        dt = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
        return dt.timestamp() if dt.tzinfo else None
    except (ValueError, TypeError, OverflowError):
        return None


def _tuple(src, sport, dst, dport, protocol):
    try:
        a, b = str(ipaddress.ip_address(src)), str(ipaddress.ip_address(dst))
        p, q = int(sport), int(dport)
        protocol = str(protocol).lower()
        if not (0 <= p <= 65535 and 0 <= q <= 65535) or protocol not in ('tcp', 'udp'):
            return None
        return protocol, tuple(sorted(((a, p), (b, q))))
    except (ValueError, TypeError):
        return None


def _flow_tuple(flow):
    return _tuple(flow.get('src_ip'), flow.get('src_port'), flow.get('dst_ip'),
                  flow.get('dst_port'), flow.get('protocol'))


def _record_tuple(record):
    f = record.get('fields', {})
    if record.get('product') != 'windows' or record.get('service') != 'sysmon' or str(f.get('EventID')) != '3':
        return None
    return _tuple(f.get('SourceIp'), f.get('SourcePort'), f.get('DestinationIp'),
                  f.get('DestinationPort'), f.get('Protocol'))


def _delta(flow, stamp):
    start, end = _stamp(flow.get('start_time')), _stamp(flow.get('end_time'))
    if stamp is None or start is None or end is None:
        return None
    return max(start - stamp, stamp - end, 0)


def verify_analysis(value):
    """Check hashes and exact tuple/time witnesses; not sensor authenticity."""
    errors = []
    try:
        if value['artifact_type'] != 'traffic_analysis' or value['schema_version'] != 1 or value['status'] != 'completed':
            raise ValueError('流量分析格式或状态不正确')
        if not re.fullmatch('[a-f0-9]{16}', value['id']):
            raise ValueError('分析标识不正确')
        events, previous = value['events'], ZERO_HASH
        if len(events) != 2:
            raise ValueError('流量输入与封存事件不完整')
        for i, event in enumerate(events, 1):
            if event['seq'] != i or event['prev_hash'] != previous or event['hash'] != digest({k:v for k,v in event.items() if k != 'hash'}):
                errors.append('流量事件链不一致')
            previous = event['hash']
        if events[0]['kind'] != 'traffic_input' or events[0]['data'] != {'raw_sha256':value['raw_sha256'], 'raw_bytes':value['raw_bytes']}:
            errors.append('输入摘要不一致')
        if events[-1]['kind'] != 'traffic_sealed' or events[-1]['data'] != {'result_digest':digest({k:value[k] for k in KEYS})}:
            errors.append('流量分析结果摘要不一致')
        if value['result']['provenance']['input_sha256'] != value['raw_sha256']:
            errors.append('解析结果来源不一致')
        flows = {f['id']:f for f in value['result']['flows']}
        scope=value['source'].get('correlation_scope')
        if scope is not None:
            if scope!=_scope(scope['windows_source_ids'],scope['network_scope']):
                errors.append('联合关联范围不规范')
            if (value['correlation_coverage'].get('allowed_source_ids')!=scope['windows_source_ids'] or
                value['correlation_coverage'].get('network_scope')!=scope['network_scope']):
                errors.append('关联覆盖范围与绑定的网络不一致')
        from .batch import _parse
        for item in value['correlations']:
            if scope is not None and (item.get('source_id') not in scope['windows_source_ids'] or item.get('network_scope')!=scope['network_scope']):
                errors.append('关联记录超出绑定的日志源或网络范围')
            record = _parse(item['source_record']['raw'], item['source_record']['line'], item['source_record']['format'])
            flow = flows[item['flow_id']]
            expected_delta = _delta(flow, _stamp(record.get('timestamp_iso')))
            if (not _record_tuple(record) or _record_tuple(record) != _flow_tuple(flow) or
                expected_delta is None or expected_delta > 120 or item['delta_seconds'] != round(expected_delta, 6) or
                item['record_sha256'] != record['sha256'] or item['evidence_id'] != record['id'] or
                item['host'] != record['host'] or item['timestamp'] != record['timestamp_iso'] or
                item['process_image'] != str(record['fields'].get('Image', '')) or
                item['process_guid'] != str(record['fields'].get('ProcessGuid', '')) or
                item['event_id'] != 3 or item['match_type'] != 'exact_network_tuple_time'):
                errors.append('主机日志与流量关联证据不一致')
    except (KeyError, ValueError, TypeError, AttributeError, IndexError, RecursionError) as exc:
        errors.append('流量分析结构无效：' + str(exc)[:120])
    return {'valid':not errors, 'errors':errors, 'event_count':len(value.get('events', [])) if isinstance(value,dict) else 0,
            'note':'校验流量结果、证据摘要与五元组及时间见证的一致性；离线包不包含完整日志批次，来源归属需另取原批次核对。模型启动前在本机逐条验证归属并重读原始抓包。不证明采集真实性、同一网络或威胁结论。'}


class TrafficManager:
    def __init__(self, app, writer):
        self.app, self.write = app, writer
        self.root = app.data_dir.resolve() / 'traffic'
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.lock = threading.RLock()
        self.stop = threading.Event()
        self.thread = None
        self.feeds = {}
        self.recovery_notices = []
        path = self.root / 'feeds.json'
        if path.exists():
            try:
                if path.stat().st_size > 32 * 1024 * 1024:
                    raise ValueError('接入状态过大')
                state = json.loads(path.read_text())
                if not isinstance(state, dict) or len(state) > 4:
                    raise ValueError('接入状态结构无效')
                for identifier, feed in state.items():
                    self._validate_feed(identifier, feed)
                self.feeds = state
            except (OSError, ValueError, KeyError, TypeError):
                self.recovery_notices = ['流量接入状态无法校验，已停止自动续读并保留原状态文件；恢复有效备份后重启服务。未覆盖游标或重建来源。']

    @staticmethod
    def _validate_feed(identifier, feed):
        keys={'id','path','format','poll_seconds','status','created_at','cursor','records','seen',
              'accepted_records','duplicate_records','pending_bytes','last_analysis_id','last_poll_at',
              'error','notices','window_records','window_omitted','poll_count'}
        if not isinstance(feed,dict) or set(feed)-{'public_dataset', 'sync_alerts', 'alert_sync'}!=keys or not re.fullmatch('[a-f0-9]{16}',identifier) or feed['id']!=identifier:
            raise ValueError('文件源字段无效')
        if type(feed.get('sync_alerts', False)) is not bool or (feed.get('sync_alerts') and
                (feed['format'] != 'suricata_eve' or 'public_dataset' in feed)):
            raise ValueError('告警同步设置无效')
        if 'alert_sync' in feed:
            receipt = feed['alert_sync']
            numbers = {'created', 'replayed', 'supplemented', 'pending_sessions'}
            if (not isinstance(receipt, dict) or feed['format'] != 'suricata_eve' or 'public_dataset' in feed or
                    set(receipt) != numbers | {'analysis_id', 'first_alert_id', 'coverage'} or
                    not re.fullmatch('[0-9a-f]{16}', receipt['analysis_id']) or
                    (receipt['first_alert_id'] is not None and not re.fullmatch('[0-9a-f]{16}', receipt['first_alert_id'])) or
                    any(type(receipt[n]) is not int or receipt[n] < 0 for n in numbers) or
                    not isinstance(receipt['coverage'], dict) or
                    (feed.get('sync_alerts') and receipt['analysis_id'] != feed['last_analysis_id'])):
                raise ValueError('告警同步回执无效')
        if 'public_dataset' in feed:
            from .paired_data import catalog
            if feed['public_dataset'] not in catalog()['datasets']:
                raise ValueError('配对流量源清单不一致')
        if feed['format'] not in ('zeek_jsonl','suricata_eve','splunk_stream_jsonl') or feed['status'] not in ('active','paused','attention'):
            raise ValueError('文件源类型或状态无效')
        if not isinstance(feed['path'],str) or not Path(feed['path']).is_absolute() or identifier!=digest({'path':feed['path'],'format':feed['format']})[:16]:
            raise ValueError('文件源路径标识无效')
        SourceCursor.from_dict(feed['cursor'])
        for key in ('accepted_records','duplicate_records','pending_bytes','window_records','window_omitted','poll_count','poll_seconds'):
            if type(feed[key]) is not int or feed[key]<0:
                raise ValueError('文件源计数无效')
        if not 1<=feed['poll_seconds']<=60 or not isinstance(feed['records'],list) or len(feed['records'])>1000 or feed['window_records']!=len(feed['records']):
            raise ValueError('文件源窗口无效')
        if not isinstance(feed['seen'],list) or len(feed['seen'])>20000 or any(not isinstance(h,str) or not re.fullmatch('[a-f0-9]{64}',h) for h in feed['seen']):
            raise ValueError('去重凭据无效')
        for record in feed['records']:
            if not isinstance(record,dict) or set(record)!={'raw','sha256','line','byte_start','byte_end','generation'}:
                raise ValueError('来源映射无效')
            if not isinstance(record['raw'],str) or len(record['raw'])>65536 or hashlib.sha256(record['raw'].encode()).hexdigest()!=record['sha256']:
                raise ValueError('窗口原文摘要无效')
        if not isinstance(feed['notices'],list) or len(feed['notices'])>30 or any(not isinstance(n,dict) for n in feed['notices']):
            raise ValueError('来源覆盖说明无效')
        if feed['last_analysis_id'] is not None and (not isinstance(feed['last_analysis_id'],str) or not re.fullmatch('[a-f0-9]{16}',feed['last_analysis_id'])):
            raise ValueError('来源分析标识无效')
        if feed['last_poll_at'] is not None and _stamp(feed['last_poll_at']) is None:
            raise ValueError('来源轮询时间无效')

    def _space(self, size):
        used = sum(p.stat().st_size for p in self.root.rglob('*') if p.is_file())
        if used + size > MAX_STORE or shutil.disk_usage(self.root).free < size + 64 * 1024 * 1024:
            raise SourceError('流量存储达到限额或磁盘空间不足；未提交接入游标', 507)

    def _committed_source_batches(self, source_ids):
        # Analysis files can precede the durable ingestion receipt. Only the
        # source's committed state authorizes automatic use of that batch.
        result = {}
        with self.app.sources.lock:
            for identifier in source_ids:
                state = self.app.sources.states.get(identifier, {})
                ids = {r.get('id') for r in state.get('recent_batches', [])}
                ids.update(r.get('analysis_id') for r in state.get('receipts', {}).values())
                ids.update(r.get('analysis_id') for r in state.get('delivery_outbox', []))
                result[identifier] = ids - {None}
        return result

    def correlate(self, result, windows_source_ids=None, network_scope=None):
        from .batch import verify_analysis as verify_logs
        scope=_scope(windows_source_ids,network_scope) if windows_source_ids is not None else None
        index = {}
        for flow in result['flows']:
            key = _flow_tuple(flow)
            if key:
                index.setdefault(key, []).append(flow)
        rows, seen = [], set()
        coverage = {'time_tolerance_seconds':120, 'scanned_batches':0, 'scanned_records':0,
                    'invalid_batches':0, 'truncated':False, 'max_batches':64, 'max_matches':80,
                    'scope':'已保存的最近 64 个日志批次，总计最多 32 MiB；仅 Sysmon 3 的完整双向五元组和流起止时间 ±120 秒。地址重用、NAT 与时钟偏差需要人工确认。'}
        if scope:
            coverage.update(allowed_source_ids=scope['windows_source_ids'],network_scope=scope['network_scope'],
                            binding='操作者明确绑定采集网络与日志源；并非独立证明传感器真实性。',
                            receipt_scope='仅使用仍保留已提交接收凭据的日志批次；未确认接收的批次不自动关联。')
        committed = self._committed_source_batches(scope['windows_source_ids']) if scope else {}
        if not index:
            return rows, coverage
        directory = self.app.data_dir / 'analyses'
        paths = sorted(directory.glob('*.json'), key=lambda p:p.stat().st_mtime, reverse=True)
        coverage['truncated'] = len(paths) > 64
        total = 0
        for path in paths[:64]:
            size = path.stat().st_size
            if total + size > 32 * 1024 * 1024:
                coverage['truncated'] = True
                break
            total += size
            try:
                batch = json.loads(path.read_text(encoding='utf-8'))
                log_source=batch.get('provenance',{}).get('collection',{}).get('source_id')
                if scope and log_source not in scope['windows_source_ids']:
                    continue
                if scope and batch.get('id') not in committed.get(log_source, set()):
                    continue
                possible = [r for r in batch.get('records', []) if _record_tuple(r) in index]
                coverage['scanned_batches'] += 1
                coverage['scanned_records'] += len(batch.get('records', []))
                if not possible:
                    continue
                if not verify_logs(batch)['valid']:
                    coverage['invalid_batches'] += 1
                    continue
                for record in possible:
                    for flow in index[_record_tuple(record)]:
                        delta = _delta(flow, _stamp(record.get('timestamp_iso')))
                        # Dedup the same raw event across overlapping rolling windows.
                        witness_key = (flow['id'], record['sha256'])
                        if delta is None or delta > 120 or witness_key in seen:
                            continue
                        if len(rows) >= 80:
                            coverage['truncated'] = True
                            return rows, coverage
                        seen.add(witness_key)
                        row = {'id':'host-' + digest(witness_key)[:16], 'flow_id':flow['id'],
                               'analysis_id':batch['id'], 'evidence_id':record['id'], 'event_id':3,
                               'host':record['host'], 'process_image':str(record['fields'].get('Image','')),
                               'process_guid':str(record['fields'].get('ProcessGuid','')),
                               'timestamp':record['timestamp_iso'], 'match_type':'exact_network_tuple_time',
                               'assessment':'candidate', 'network_scope_confirmed':False,
                               'delta_seconds':round(delta,6), 'source_sha256':batch['provenance']['input_sha256'],
                               'source_seal':batch['events'][-1]['hash'], 'record_sha256':record['sha256'],
                               'source_record':{'raw':record['raw'], 'line':record['line'],
                                                'format':'windows_event' if batch['request']['format']=='windows_xml' else batch['request']['format']}}
                        if scope:
                            row.update(source_id=log_source,network_scope=scope['network_scope'],operator_scope_assertion=True)
                        rows.append(row)
            except (ValueError, OSError, KeyError, TypeError):
                coverage['invalid_batches'] += 1
        return rows, coverage

    def ingest(self, raw, format, filename, *, source=None, feed_id=None, parent_id=None):
        from .traffic_engine import analyze
        if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_RAW:
            raise ValueError('流量文件须为非空文件且不超过 8 MiB')
        if not isinstance(filename, str) or not 1 <= len(filename) <= 200 or any(ord(c)<32 for c in filename):
            raise ValueError('文件名无效')
        filename = filename.replace('\\','/').rsplit('/',1)[-1]
        result = analyze(raw, format, filename)
        scope=(source or {}).get('correlation_scope',{})
        if (source or {}).get('kind') in ('alert_flow_selection', 'gateway_demo'):
            rows = []
            coverage = {'scope': '仅核查所选 EVE 行，未扩展读取其他主机日志。', 'scanned_batches': 0,
                        'scanned_records': 0, 'invalid_batches': 0, 'truncated': False}
        else:
            rows, coverage = self.correlate(result,scope.get('windows_source_ids'),scope.get('network_scope'))
        raw_hash = hashlib.sha256(raw).hexdigest()
        metadata = {'raw_sha256':raw_hash, 'format':result['provenance']['format'], 'filename':filename,
                    'source':source or {'kind':'local_import'}, 'feed_id':feed_id, 'parent_id':parent_id,
                    'correlations':rows, 'correlation_coverage':coverage}
        identifier = digest(metadata)[:16]
        with self.lock:
            existing = self.root / 'analyses' / (identifier + '.json')
            if existing.exists():
                return self.get(identifier)
            artifact = {**metadata, 'id':identifier, 'artifact_type':'traffic_analysis', 'schema_version':1,
                        'app_version':__version__, 'created_at':now(), 'status':'completed', 'raw_bytes':len(raw), 'result':result}
            chain = EventChain()
            chain.append('traffic_sensor','intake','traffic_input','ok','登记流量证据',{'raw_sha256':raw_hash,'raw_bytes':len(raw)})
            chain.append('traffic_sensor','audit','traffic_sealed','ok','封存流量分析及日志关联',{'result_digest':digest({k:artifact[k] for k in KEYS})})
            artifact['events'] = chain.events
            artifact['audit'] = verify_analysis(artifact)
            if not artifact['audit']['valid']:
                raise ValueError('流量证据内部校验失败')
            self._space(len(raw) + len(json.dumps(artifact).encode('utf-8')) + 65536)
            blob = self.root / 'raw' / (raw_hash + '.bin')
            blob.parent.mkdir(exist_ok=True, mode=0o700)
            if not blob.exists():
                temp = blob.with_suffix('.tmp')
                fd = os.open(temp, os.O_CREAT|os.O_TRUNC|os.O_WRONLY, 0o600)
                with os.fdopen(fd,'wb') as handle:
                    handle.write(raw)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(temp,blob)
            self.write(existing, artifact)
            return deepcopy(artifact)

    def analyze(self, payload):
        if set(payload) - {'format','filename','content_base64'}:
            raise ValueError('不支持的流量导入参数')
        try:
            raw = base64.b64decode(payload['content_base64'], validate=True)
        except (ValueError, TypeError, KeyError):
            raise ValueError('流量文件编码不正确') from None
        return self.ingest(raw,payload.get('format','auto'),payload.get('filename','capture.pcap'))

    def get(self, identifier, *, validate_raw=False):
        if not isinstance(identifier,str) or not re.fullmatch('[a-f0-9]{16}',identifier):
            raise SourceError('流量分析不存在',404)
        path = self.root / 'analyses' / (identifier+'.json')
        if not path.exists():
            raise SourceError('流量分析不存在',404)
        if path.stat().st_size > 16 * 1024 * 1024:
            raise SourceError('流量分析文件超出限制',413)
        value = json.loads(path.read_text(encoding='utf-8'))
        value['audit'] = verify_analysis(value)
        if not value['audit']['valid']:
            raise SourceError('流量分析校验失败',409)
        if validate_raw:
            from .traffic_engine import analyze
            raw = self.raw(value)
            if analyze(raw, value['format'], value['filename']) != value['result']:
                raise SourceError('流量原始证据与解析结果不一致',409)
            if value['source'].get('kind') == 'public_paired_capture':
                expected = self._public_records(value['source']['public_dataset'], raw.decode('utf-8').splitlines())
                if expected != value['source'].get('public_record_map'):
                    raise SourceError('配对流量原始来源坐标无法核验',409)
            from .batch import verify_analysis as verify_logs
            sources = {}
            for item in value['correlations']:
                source_id=item['analysis_id']
                if source_id not in sources:
                    batch=self.app.get_analysis(source_id) if isinstance(source_id,str) and re.fullmatch('[a-f0-9]{16}',source_id) else None
                    if batch is None or not verify_logs(batch)['valid']:
                        raise SourceError('关联日志来源缺失或未通过校验',409)
                    sources[source_id]=batch
                batch=sources[source_id]
                scope=value['source'].get('correlation_scope')
                if scope and (batch.get('provenance',{}).get('collection',{}).get('source_id')!=item.get('source_id') or item.get('source_id') not in scope['windows_source_ids']):
                    raise SourceError('关联日志不属于绑定的采集源',409)
                if scope and source_id not in self._committed_source_batches([item['source_id']])[item['source_id']]:
                    raise SourceError('关联日志没有仍可核验的已提交接收凭据；未启动自动分析',409)
                record=next((r for r in batch['records'] if r['id']==item['evidence_id']),None)
                if (batch['provenance']['input_sha256']!=item['source_sha256'] or batch['events'][-1]['hash']!=item['source_seal'] or
                    record is None or record['sha256']!=item['record_sha256'] or record['raw']!=item['source_record']['raw'] or record['line']!=item['source_record']['line']):
                    raise SourceError('关联记录不属于声称的日志批次',409)
        return value

    def raw(self, value):
        sha = value['raw_sha256']
        if not re.fullmatch('[a-f0-9]{64}',sha):
            raise SourceError('原始流量摘要无效',409)
        path = self.root / 'raw' / (sha+'.bin')
        if not path.exists() or path.stat().st_size != value['raw_bytes'] or path.stat().st_size > MAX_RAW:
            raise SourceError('原始流量文件缺失或大小异常',409)
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != sha:
            raise SourceError('原始流量文件摘要不一致',409)
        return raw

    def refresh_scoped(self, identifier, source_ids, network_scope):
        return self.refresh(identifier,windows_source_ids=source_ids,network_scope=network_scope)

    def refresh(self, identifier, *, windows_source_ids=None, network_scope=None):
        old = self.get(identifier, validate_raw=True)
        source=deepcopy(old['source'])
        if windows_source_ids is not None:
            source['correlation_scope']=_scope(windows_source_ids,network_scope)
        elif network_scope is not None:
            raise ValueError('指定网络范围时必须显式选择日志源')
        scope=source.get('correlation_scope',{})
        rows, coverage = self.correlate(old['result'],scope.get('windows_source_ids'),scope.get('network_scope'))
        if rows == old['correlations'] and coverage == old['correlation_coverage'] and source==old['source']:
            return old
        return self.ingest(self.raw(old),old['format'],old['filename'],source=source,feed_id=old['feed_id'],parent_id=old['id'])

    def list(self):
        summaries = []
        for path in sorted((self.root/'analyses').glob('*.json'),key=lambda p:p.stat().st_mtime,reverse=True)[:50]:
            try:
                a=self.get(path.stem)
                summaries.append({k:a[k] for k in ('id','filename','format','created_at','feed_id','parent_id','raw_sha256','source')} | {'overview':a['result']['overview'],'correlation_count':len(a['correlations'])})
            except (OSError,ValueError,SourceError):
                continue
        with self.lock:
            return {'analyses':summaries,'feeds':[self._public_feed(v) for v in self.feeds.values()], 'recovery_notices':deepcopy(self.recovery_notices)}

    def _public_feed(self, value):
        return deepcopy({k:v for k,v in value.items() if k not in ('cursor','records','seen')})

    def create_feed(self, payload):
        if self.recovery_notices:
            raise SourceError(self.recovery_notices[0],409)
        if set(payload)-{'path','format','poll_seconds','start_position','sync_alerts'} or payload.get('format') not in ('zeek_jsonl','suricata_eve','splunk_stream_jsonl'):
            raise ValueError('持续接入支持 Zeek JSONL、Suricata EVE 或 Splunk Stream TCP JSONL 文件')
        sync = payload.get('sync_alerts', False)
        if type(sync) is not bool or (sync and payload['format'] != 'suricata_eve'):
            raise ValueError('只有 Suricata EVE 来源可启用告警同步')
        seconds=payload.get('poll_seconds',3)
        if type(seconds) is not int or not 1<=seconds<=60:
            raise ValueError('轮询间隔应为 1—60 秒')
        path=payload.get('path')
        cursor=initial_cursor(path,payload.get('start_position','beginning'),forbidden_roots=(self.app.data_dir.resolve(),))
        with self.lock:
            for f in self.feeds.values():
                if f['path']==path and f['format']==payload['format']:
                    if 'sync_alerts' in payload and sync != f.get('sync_alerts', False):
                        raise SourceError('此来源已经存在，请在来源列表中切换告警同步', 409)
                    return self._public_feed(f)
            if len(self.feeds)>=4:
                raise ValueError('最多接入 4 个流量文件源')
            identifier=digest({'path':path,'format':payload['format']})[:16]
            f={'id':identifier,'path':path,'format':payload['format'],'poll_seconds':seconds,'status':'active',
               'created_at':now(),'cursor':cursor,'records':[],'seen':[],'accepted_records':0,'duplicate_records':0,
               'pending_bytes':0,'last_analysis_id':None,'last_poll_at':None,'error':None,'notices':[],
               'window_records':0,'window_omitted':0,'poll_count':0}
            if sync:
                f['sync_alerts'] = True
            candidate={**self.feeds,identifier:f}
            self.write(self.root/'feeds.json',candidate)
            self.feeds=candidate
            return self._public_feed(f)

    @staticmethod
    def _public_records(metadata, rows):
        from .paired_data import load_dataset
        loaded = load_dataset(metadata['id'])
        if metadata != loaded['metadata']:
            raise ValueError('配对公开数据版本发生变化')
        allowed = {r['raw']:r['origin'] for r in loaded['traffic']}
        if any(row not in allowed for row in rows):
            raise ValueError('流量行不属于已核验的公开配对来源；未提交游标')
        return [{'analysis_record':i,'origin':deepcopy(allowed[row])} for i,row in enumerate(rows,1)]

    def create_public_feed(self, path, metadata):
        self._public_records(metadata, [])
        feed = self.create_feed({'path':path,'format':metadata['traffic_format'],'poll_seconds':1})
        with self.lock:
            current = self.feeds[feed['id']]
            if current.get('public_dataset') == metadata:
                return self._public_feed(current)
            if current.get('public_dataset') is not None or current['accepted_records']:
                raise ValueError('不能将已有来源改写为公开配对数据')
            updated = deepcopy(current)
            updated['public_dataset'] = deepcopy(metadata)
            states = {**self.feeds,feed['id']:updated}
            self.write(self.root/'feeds.json',states)
            self.feeds = states
            return self._public_feed(updated)

    def set_alert_sync(self, identifier, enabled):
        with self.lock:
            if identifier not in self.feeds:
                raise SourceError('流量文件源不存在', 404)
            feed = deepcopy(self.feeds[identifier])
            if type(enabled) is not bool or feed['format'] != 'suricata_eve' or feed.get('public_dataset'):
                raise SourceError('只允许切换 Suricata EVE 文件的告警同步')
            feed['sync_alerts'] = enabled
            if enabled and feed['last_analysis_id']:
                feed['alert_sync'] = self.app.alert_workbench.import_gateway(feed['last_analysis_id'])
            candidate = {**self.feeds, identifier: feed}
            self.write(self.root / 'feeds.json', candidate)
            self.feeds = candidate
            return self._public_feed(feed)

    def control(self, identifier, action):
        if action=='poll':
            return self.poll(identifier)
        with self.lock:
            if identifier not in self.feeds:
                raise SourceError('流量文件源不存在',404)
            if action not in ('pause','resume'):
                raise ValueError('不支持的流量控制操作')
            f=deepcopy(self.feeds[identifier])
            f['status']='paused' if action=='pause' else 'active'
            f['error']=None
            candidate={**self.feeds,identifier:f}
            self.write(self.root/'feeds.json',candidate)
            self.feeds=candidate
            return self._public_feed(f)

    def poll(self, identifier):
        # Serialize each cursor transaction including analysis persistence. A crash
        # before the cursor commit can only replay the same deterministic artifact.
        with self.lock:
            if identifier not in self.feeds:
                raise SourceError('流量文件源不存在',404)
            f=deepcopy(self.feeds[identifier])
            if f['status']!='active':
                return self._public_feed(f)
            try:
                batch=read_batch(f['path'],f['cursor'],max_line_chars=65536,forbidden_roots=(self.app.data_dir.resolve(),))
                known=set(f['seen'])
                fresh=[]
                for row in batch['lines']:
                    raw=row['raw']
                    if not raw.strip():
                        continue
                    try:
                        key=digest(json.loads(raw))
                    except (ValueError,TypeError,RecursionError):
                        key=hashlib.sha256(raw.encode()).hexdigest()
                    if key in known:
                        f['duplicate_records']+=1
                        continue
                    if len(known)>=20000:
                        raise ValueError('本流已保留 20000 条去重凭据，请归档后新建来源；本轮未提交')
                    known.add(key)
                    fresh.append({'raw':raw,'sha256':hashlib.sha256(raw.encode()).hexdigest(),
                                  'line':row['line'],'byte_start':row['byte_start'],'byte_end':row['byte_end'],
                                  'generation':batch['generation']})
                if fresh:
                    records=f['records']+fresh
                    omitted=max(0,len(records)-1000)
                    records=records[-1000:]
                    # Match the single import byte budget as well as row bounds.
                    while sum(len(r['raw'].encode())+1 for r in records)>MAX_RAW:
                        records.pop(0)
                        omitted+=1
                    raw=('\n'.join(r['raw'] for r in records)+'\n').encode()
                    source={'kind':'continuous_file','feed_id':identifier,'path':f['path'],
                            'window_omitted':f['window_omitted']+omitted,
                            'record_map':[{k:v for k,v in r.items() if k!='raw'} for r in records],
                            'cursor':batch['cursor'],'notices':batch['notices']}
                    if f.get('public_dataset'):
                        source.update(kind='public_paired_capture',public_dataset=deepcopy(f['public_dataset']),
                            public_record_map=self._public_records(f['public_dataset'], [r['raw'] for r in records]))
                    artifact=self.ingest(raw,f['format'],Path(f['path']).name,source=source,feed_id=identifier,parent_id=f['last_analysis_id'])
                    if f.get('sync_alerts'):
                        # Commit alerts before the cursor. Replaying a window after
                        # a failed checkpoint reuses the sensor event identities.
                        f['alert_sync'] = self.app.alert_workbench.import_gateway(artifact['id'])
                    f.update(records=records,last_analysis_id=artifact['id'],window_records=len(records),
                             window_omitted=f['window_omitted']+omitted,accepted_records=f['accepted_records']+len(fresh))
                f.update(cursor=batch['cursor'],seen=sorted(known),pending_bytes=batch['pending_bytes'],
                         notices=(f['notices']+batch['notices'])[-30:],last_poll_at=now(),error=None,poll_count=f['poll_count']+1)
            except (CollectorError,ValueError,SourceError,OSError) as exc:
                # Leave all cursor / dedup / statistics as of the last commit.
                f=deepcopy(self.feeds[identifier])
                f.update(error=str(exc)[:240],last_poll_at=now())
                if isinstance(exc,ValueError) and not isinstance(exc,CollectorError):
                    f['status']='attention'
            candidate={**self.feeds,identifier:f}
            self.write(self.root/'feeds.json',candidate)
            self.feeds=candidate
            return self._public_feed(f)

    def start(self):
        if self.thread and self.thread.is_alive():
            return
        self.stop.clear()
        def work():
            while not self.stop.wait(1):
                with self.lock:
                    due=[f['id'] for f in self.feeds.values() if f['status']=='active' and
                         (not f['last_poll_at'] or time.time()-(_stamp(f['last_poll_at']) or 0)>=f['poll_seconds'])]
                for identifier in due:
                    if self.stop.is_set():
                        break
                    try:
                        self.poll(identifier)
                    except (OSError,ValueError,SourceError):
                        pass
        self.thread=threading.Thread(target=work,daemon=True,name='traffic-file-tail')
        self.thread.start()

    def close(self):
        self.stop.set()
        if self.thread:
            self.thread.join(timeout=5)
