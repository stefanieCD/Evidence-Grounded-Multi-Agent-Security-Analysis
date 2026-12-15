"""Bounded packet acquisition and crash-safe incremental classic-PCAP ingestion.

The service never elevates privileges, changes capture device permissions, runs a
shell, or adopts an unrelated process. Native capture uses a fixed tcpdump binary
and a structured, mandatory host/port filter. External PCAP files are read only.
Only complete packets are committed; every analysis carries the original file
identity, generation, packet number and byte range. Capture is not a guarantee of
sensor authenticity, packet completeness, or a confirmed Windows host identity.
"""
import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
import uuid
from copy import deepcopy
from pathlib import Path

from .collectors import CollectorError, _open, _PRIVATE_DIRS, _PRIVATE_FILES, _PRIVATE_NAME
from .engine import now
from .security import digest
from .sources import SourceError

MAX_SESSIONS = 8
MAX_CAPTURE_BYTES = 32 * 1024 * 1024
MAX_PACKETS = 50000
MAX_RECORD_BYTES = 1024 * 1024
MAX_BATCH_BYTES = 2 * 1024 * 1024
SNAPLEN = 256
MAGICS = {b'\xd4\xc3\xb2\xa1': ('<', 1000000), b'\xa1\xb2\xc3\xd4': ('>', 1000000),
          b'\x4d\x3c\xb2\xa1': ('<', 1000000000), b'\xa1\xb2\x3c\x4d': ('>', 1000000000)}
CURSOR_KEYS = {'dev', 'inode', 'offset', 'packet_index', 'generation', 'header_hex', 'anchor'}


def _pcap_path(value, forbidden_roots=()):
    if not isinstance(value, str) or not value or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError('请选择本机 PCAP 文件的绝对路径')
    p = Path(value)
    if not p.is_absolute() or '..' in p.parts or value.startswith(('//', '\\\\')):
        raise ValueError('PCAP 路径必须为本机绝对路径，不能包含上级跳转或网络共享')
    if p.suffix.lower() not in ('.pcap', '.cap'):
        raise ValueError('连续抓包接入目前仅支持经典 PCAP；PCAPNG 可使用文件导入')
    if (any(x.casefold() in _PRIVATE_DIRS for x in p.parts) or
            p.name.casefold() in _PRIVATE_FILES or _PRIVATE_NAME.search(p.name)):
        raise ValueError('不能接入私有设置或凭据目录中的文件')
    for root in forbidden_roots:
        try:
            if os.path.commonpath((str(p).casefold(), str(Path(root).absolute()).casefold())) == str(Path(root).absolute()).casefold():
                raise ValueError('不能把应用私有目录配置为外部抓包来源')
        except ValueError as exc:
            if str(exc).startswith('不能'):
                raise
    if os.name == 'nt':
        import ctypes
        drive_type = ctypes.windll.kernel32.GetDriveTypeW(p.anchor)
        if drive_type not in (2, 3, 5, 6):
            raise ValueError('抓包来源必须是本机驱动器')
    return str(p)


def _cursor(value):
    if value is None:
        return None
    if not isinstance(value, dict) or set(value) != CURSOR_KEYS:
        raise ValueError('PCAP 游标字段无效')
    if any(type(value[k]) is not int or value[k] < 0 for k in ('dev', 'inode', 'offset', 'packet_index', 'generation')):
        raise ValueError('PCAP 游标计数无效')
    if value['offset'] < 24 or value['offset'] > 2 ** 63 - 1:
        raise ValueError('PCAP 游标边界无效')
    if not re.fullmatch('[0-9a-f]{48}', value['header_hex']) or not re.fullmatch('[0-9a-f]{64}', value['anchor']):
        raise ValueError('PCAP 游标摘要无效')
    header = bytes.fromhex(value['header_hex'])
    if header[:4] not in MAGICS:
        raise ValueError('PCAP 游标格式无效')
    return deepcopy(value)


def _header(raw):
    if raw[:4] not in MAGICS:
        raise ValueError('连续接入需要经典 PCAP 文件；不支持 PCAPNG 或文本伪装抓包')
    order, divisor = MAGICS[raw[:4]]
    major, minor, zone, sigfigs, snaplen, linktype = struct.unpack(order + 'HHiiii', raw[4:])
    if (major, minor) != (2, 4) or snaplen <= 0 or snaplen > MAX_RECORD_BYTES:
        raise ValueError('PCAP 文件版本或抓取长度不受支持')
    return order, divisor, snaplen


def read_pcap_batch(path, cursor=None, *, max_packets=250, max_bytes=MAX_BATCH_BYTES,
                    start_position='beginning'):
    """Read a proposed transaction. Caller commits cursor only after ingestion.

    Missing final headers/bodies remain pending. Rotation and copytruncate start a
    new generation with explicit coverage notices; unread old tails cannot be
    recovered after an external producer removes the original inode.
    """
    old = _cursor(cursor)
    if type(max_packets) is not int or not 1 <= max_packets <= 500:
        raise ValueError('批次包数必须为 1—500')
    if type(max_bytes) is not int or not 24 <= max_bytes <= MAX_BATCH_BYTES:
        raise ValueError('批次字节限制无效')
    if start_position not in ('beginning', 'end'):
        raise ValueError('抓包起点无效')
    fd = _open(path)
    with os.fdopen(fd, 'rb') as handle:
        info = os.fstat(handle.fileno())
        header = handle.read(24)
        if len(header) < 24:
            return {'raw': b'', 'cursor': old, 'records': [], 'pending_bytes':len(header),
                    'notices':[], 'skipped_packets':0, 'observed_bytes':info.st_size}
        order, divisor, snaplen = _header(header)
        notices = []
        changed = old is not None and (old['dev'], old['inode']) != (info.st_dev, info.st_ino)
        rewritten = False
        if old is not None and not changed:
            if info.st_size < old['offset'] or old['header_hex'] != header.hex():
                rewritten = True
            else:
                handle.seek(max(0, old['offset'] - 256))
                if hashlib.sha256(handle.read(min(old['offset'], 256))).hexdigest() != old['anchor']:
                    rewritten = True
        if changed or rewritten:
            notices.append({'kind':'rotation' if changed else 'rewrite',
                            'message':'来源已切换或改写；从新文件首包继续，无法证明旧文件未读尾部完整。',
                            'previous_generation':old['generation'], 'previous_offset':old['offset']})
        generation = old['generation'] + 1 if changed or rewritten else (old['generation'] if old else 0)
        offset = 24 if old is None or changed or rewritten else old['offset']
        packet_index = 0 if old is None or changed or rewritten else old['packet_index']
        # An explicitly selected end position is aligned by validating complete
        # records. No arbitrary byte seek can become an invented packet boundary.
        skip = old is None and start_position == 'end'
        if skip and info.st_size > MAX_CAPTURE_BYTES:
            raise ValueError('跳到文件末尾仅支持不超过 32 MiB 的抓包文件')
        scanned = 0
        skipped = 0
        chunks = []
        records = []
        byte_count = 24
        pending = 0
        handle.seek(offset)
        # Never scan an unbounded hostile file just to find a boundary.
        while scanned < MAX_PACKETS:
            record_start = handle.tell()
            packet_header = handle.read(16)
            if not packet_header:
                break
            if len(packet_header) < 16:
                pending = len(packet_header)
                break
            seconds, fraction, captured, original = struct.unpack(order + 'IIII', packet_header)
            if captured > snaplen or captured > MAX_RECORD_BYTES or original < captured or fraction >= divisor:
                raise ValueError('PCAP 包头长度或时间戳无效；本轮未提交游标')
            if not skip and byte_count + 16 + captured > max_bytes:
                if not records:
                    raise ValueError('单包超过本批次字节上限')
                break
            packet = handle.read(captured)
            if len(packet) < captured:
                pending = 16 + len(packet)
                break
            scanned += 1
            packet_index += 1
            offset = handle.tell()
            if skip:
                skipped += 1
                continue
            complete = packet_header + packet
            chunks.append(complete)
            byte_count += len(complete)
            records.append({'analysis_packet':len(records)+1, 'packet_index':packet_index,
                            'byte_start':record_start, 'byte_end':offset, 'generation':generation,
                            'record_sha256':hashlib.sha256(complete).hexdigest(),
                            'captured_bytes':captured, 'original_bytes':original})
            if len(records) >= max_packets:
                break
        if skip and scanned >= MAX_PACKETS and offset < info.st_size:
            raise ValueError('跳到文件末尾超过 50000 个包的验证限额；请使用较小的捕获文件或从头接入')
        handle.seek(max(0, offset - 256))
        anchor = hashlib.sha256(handle.read(min(offset, 256))).hexdigest()
        proposed = {'dev':info.st_dev,'inode':info.st_ino,'offset':offset,'packet_index':packet_index,
                    'generation':generation,'header_hex':header.hex(),'anchor':anchor}
        return {'raw':header+b''.join(chunks) if chunks else b'', 'cursor':proposed,
                'records':records,'pending_bytes':pending,'notices':notices,
                'skipped_packets':skipped,'observed_bytes':info.st_size}


def _native_executable():
    candidates = ('/usr/sbin/tcpdump',) if sys.platform == 'darwin' else ('/usr/bin/tcpdump', '/usr/sbin/tcpdump')
    return next((p for p in candidates if os.path.isfile(p) and os.access(p, os.X_OK)), None)


def _filter(hosts, ports, protocol):
    terms = []
    if protocol != 'any':
        terms.append(protocol)
    if hosts:
        terms.append('(' + ' or '.join('host ' + host for host in hosts) + ')')
    if ports:
        terms.append('(' + ' or '.join('port ' + str(port) for port in ports) + ')')
    if not hosts and not ports:
        raise ValueError('采集范围必须显式指定至少一个主机 IP 或端口')
    return ' and '.join(terms)


class TrafficCaptureManager:
    def __init__(self, app, writer):
        self.app, self.write = app, writer
        self.root = app.data_dir.resolve() / 'traffic-captures'
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.lock = threading.RLock()
        self.stop_event = threading.Event()
        self.thread = None
        self.processes = {}
        self.stderr = {}
        self.sessions = {}
        self.recovery_notices = []
        state_path = self.root / 'sessions.json'
        if state_path.exists():
            try:
                if state_path.stat().st_size > 2 * 1024 * 1024:
                    raise ValueError('采集状态过大')
                value = json.loads(state_path.read_text())
                if not isinstance(value, dict) or len(value) > MAX_SESSIONS:
                    raise ValueError('采集状态无效')
                for identifier, session in value.items():
                    self._validate(identifier, session)
                    if session['mode'] == 'native' and session['status'] in ('active','draining'):
                        session.update(status='attention', error='服务重启；未接管旧进程或自动重启网卡捕获。可从捕获文件续读或新建任务。',
                                       error_code='native_interrupted', finished_at=now())
                self.sessions = value
            except (OSError, ValueError, KeyError, TypeError):
                self.recovery_notices = ['采集状态未通过校验，已停止恢复；原状态文件保留，请恢复有效备份。']

    def _validate(self, identifier, value):
        if (not isinstance(value, dict) or not re.fullmatch('[0-9a-f]{16}', identifier) or value.get('id') != identifier or
                value.get('mode') not in ('native','pcap_tail') or value.get('status') not in ('active','draining','paused','stopped','completed','attention')):
            raise ValueError('采集任务标识或状态无效')
        _cursor(value['cursor'])
        for key in ('accepted_packets','accepted_bytes','analysis_count','pending_bytes','skipped_packets','poll_count'):
            if type(value.get(key)) is not int or value[key] < 0:
                raise ValueError('采集任务计数无效')
        checked=self._parameters({k:value[k] for k in ('mode','interface','path','hosts','ports','protocol','duration_seconds',
                                             'packet_limit','byte_limit','batch_packets','poll_seconds','start_position')}, recover=True)
        if any(value.get(key)!=expected for key,expected in checked.items()):
            raise ValueError('采集配置与规范化约束不一致')
        if value['mode'] == 'native' and Path(value['path']) != self.root / (identifier + '.pcap'):
            raise ValueError('原生采集路径无效')
        if not isinstance(value['notices'], list) or len(value['notices']) > 40:
            raise ValueError('来源覆盖记录无效')
        if not isinstance(value.get('started_epoch'), (int, float)) or not 0 < value['started_epoch'] < 2 ** 40:
            raise ValueError('采集时间无效')

    def interfaces(self):
        try:
            return [{'index':index, 'name':name} for index,name in socket.if_nameindex() if re.fullmatch('[A-Za-z0-9_.:-]{1,80}', name)]
        except OSError:
            return []

    def capabilities(self):
        exe = _native_executable()
        permission = 'unknown'
        reason = '由捕获工具在启动时校验设备访问权限；系统不会自动提权。'
        if sys.platform == 'darwin':
            devices = list(Path('/dev').glob('bpf*'))
            permission = 'available' if any(os.access(str(p),os.R_OK|os.W_OK) for p in devices) else 'denied'
            if permission == 'denied':
                reason = '当前账户无 BPF 抓包设备权限；可接入由已有传感器写入的 PCAP，系统不会修改设备权限。'
        if exe is None:
            reason = '未找到受支持的 tcpdump；可以接入外部传感器 PCAP。'
        return {'native':{'available':exe is not None and permission != 'denied', 'executable':exe,
                          'permission':permission,'reason':reason},
                'pcap_tail':{'available':True,'formats':['pcap']},'interfaces':self.interfaces(),
                'limits':{'sessions':MAX_SESSIONS,'duration_seconds':600,'packets':MAX_PACKETS,
                          'bytes':MAX_CAPTURE_BYTES,'batch_packets':500,'snaplen':SNAPLEN,
                          'capture_store_bytes':256*1024*1024}}

    def _parameters(self, payload, recover=False):
        allowed = {'mode','interface','path','hosts','ports','protocol','duration_seconds','packet_limit',
                   'byte_limit','batch_packets','poll_seconds','start_position'}
        if not isinstance(payload, dict) or set(payload) - allowed:
            raise ValueError('不支持的实时采集参数')
        p = {'mode':'native','interface':None,'path':None,'hosts':[],'ports':[],'protocol':'tcp',
             'duration_seconds':120,'packet_limit':5000,'byte_limit':8*1024*1024,
             'batch_packets':100,'poll_seconds':2,'start_position':'end', **payload}
        for key, lower, upper in (('duration_seconds',1,600),('packet_limit',1,MAX_PACKETS),
                                  ('byte_limit',1024*1024,MAX_CAPTURE_BYTES),('batch_packets',1,500),('poll_seconds',1,10)):
            if type(p[key]) is not int or not lower <= p[key] <= upper:
                raise ValueError(key + ' 超出受控采集范围')
        if p['mode'] not in ('native','pcap_tail') or p['protocol'] not in ('tcp','udp','any') or p['start_position'] not in ('beginning','end'):
            raise ValueError('采集模式、协议或起点无效')
        if not isinstance(p['hosts'],list) or len(p['hosts'])>16 or not isinstance(p['ports'],list) or len(p['ports'])>16:
            raise ValueError('主机与端口列表分别最多 16 项')
        if any(not isinstance(x,str) for x in p['hosts']):
            raise ValueError('主机地址必须为字符串')
        try:
            p['hosts'] = sorted(set(str(ipaddress.ip_address(x)) for x in p['hosts']))
        except ValueError:
            raise ValueError('主机筛选只接受明确的 IPv4 或 IPv6 地址') from None
        if len(p['hosts']) != len(set(payload.get('hosts',[]))):
            raise ValueError('主机地址字段无效或不是规范化 IP')
        if any(type(x) is not int or not 1 <= x <= 65535 for x in p['ports']):
            raise ValueError('端口必须为 1—65535 的整数')
        p['ports'] = sorted(set(p['ports']))
        if p['mode'] == 'native':
            if not isinstance(p['interface'],str) or not re.fullmatch('[A-Za-z0-9_.:-]{1,80}',p['interface']):
                raise ValueError('必须显式指定一个网卡名称')
            if not recover and p['interface'] not in {x['name'] for x in self.interfaces()}:
                raise ValueError('指定网卡不在当前本机网卡清单中')
            p['filter'] = _filter(p['hosts'],p['ports'],p['protocol'])
            # Fixed snaplen and bounded count impose a hard maximum even between
            # polls; there is no unchecked ring rotation or unlimited subprocess.
            if 24+p['packet_limit']*(SNAPLEN+16) > p['byte_limit']:
                raise ValueError('包数上限与 256 字节抓取长度会超过字节限额，请降低包数或增加字节限额')
            p['start_position'] = 'beginning'
        else:
            p['path'] = _pcap_path(p['path'], (self.app.data_dir.resolve(),))
            if p['interface'] is not None or p['hosts'] or p['ports']:
                raise ValueError('外部 PCAP 按已有传感器范围接入；不能把显示过滤误称为采集过滤')
            p['filter'] = None
        return p

    def _public(self, value):
        return deepcopy({k:v for k,v in value.items() if k not in ('cursor','started_epoch')})

    def status(self):
        with self.lock:
            return {'capabilities':self.capabilities(), 'sessions':[self._public(s) for s in self.sessions.values()],
                    'recovery_notices':deepcopy(self.recovery_notices)}

    def _save(self, value):
        candidate = {**self.sessions, value['id']:deepcopy(value)}
        self.write(self.root/'sessions.json',candidate)
        self.sessions = candidate

    def _space(self, allowance):
        used = sum(p.stat().st_size for p in self.root.iterdir() if p.is_file())
        if used + allowance > 256*1024*1024 or shutil.disk_usage(self.root).free < allowance + 64*1024*1024:
            raise SourceError('实时捕获存储限额或磁盘空间不足',507)

    def create(self, payload):
        p = self._parameters(payload)
        with self.lock:
            if self.recovery_notices:
                raise SourceError(self.recovery_notices[0],409)
            if len(self.sessions)>=MAX_SESSIONS:
                raise ValueError('最多保留 8 个实时采集任务，请先归档现有任务')
            if sum(s['status']=='active' for s in self.sessions.values()) >= 2:
                raise ValueError('最多同时运行 2 个采集任务')
            if p['mode']=='pcap_tail':
                # Check regular/no-follow file at creation; an empty new capture
                # is allowed and waits for its complete global header.
                fd=_open(p['path']); os.close(fd)
                if any(s['mode']=='pcap_tail' and s['path']==p['path'] and s['status']=='active' for s in self.sessions.values()):
                    raise ValueError('此抓包文件已有活动接入任务')
            identifier=uuid.uuid4().hex[:16]
            value={**p,'id':identifier,'status':'active','created_at':now(),'started_at':now(),
                   'started_epoch':time.time(),'finished_at':None,'cursor':None,'accepted_packets':0,
                   'accepted_bytes':0,'analysis_count':0,'skipped_packets':0,'pending_bytes':0,
                   'last_analysis_id':None,'last_poll_at':None,'error':None,'error_code':None,
                   'notices':[],'poll_count':0}
            if p['mode']=='native':
                value['path']=str(self.root/(identifier+'.pcap'))
                self._space(p['byte_limit'])
                # Precommit before spawning so unexpected process loss is visible.
                self._save(value)
                self._launch(value)
            try:
                self._save(value)
            except BaseException:
                self._terminate(identifier)
                raise
            return self._public(value)

    def _launch(self, value):
        exe=_native_executable()
        if not exe:
            value.update(status='attention',error='未找到受支持的 tcpdump',error_code='capture_unavailable',finished_at=now())
            return
        if self.capabilities()['native']['permission']=='denied':
            value.update(status='attention',error=self.capabilities()['native']['reason'],error_code='permission_denied',finished_at=now())
            return
        command=[exe,'-p','-n','-U','-s',str(SNAPLEN),'-i',value['interface'],'-c',str(value['packet_limit']),
                 '-G',str(value['duration_seconds']),'-W','1','-w',value['path'].replace('%','%%'),value['filter']]
        # tcpdump's own single-rotation deadline additionally bounds capture if
        # the parent exits unexpectedly; no cyclic overwrite or postrotate hook.
        try:
            fd=os.open(value['path'],os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
            os.close(fd)
            process=subprocess.Popen(command,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                                     stderr=subprocess.PIPE,shell=False,close_fds=True,
                                     env={'PATH':'/usr/bin:/bin:/usr/sbin:/sbin','LANG':'C','LC_ALL':'C'})
        except OSError as exc:
            value.update(status='attention',error='捕获进程无法启动：'+str(exc)[:160],error_code='spawn_failed',finished_at=now())
            return
        identifier=value['id']; self.processes[identifier]=process; self.stderr[identifier]=''
        def drain():
            try:
                while True:
                    chunk=process.stderr.read(1024)
                    if not chunk:
                        break
                    with self.lock:
                        self.stderr[identifier]=(self.stderr.get(identifier,'')+chunk.decode('utf-8','replace'))[-4096:]
            finally:
                process.stderr.close()
        threading.Thread(target=drain,daemon=True,name='capture-stderr-'+identifier).start()

    def _terminate(self, identifier):
        process=self.processes.get(identifier)
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill(); process.wait(timeout=2)
        return process

    def poll(self, identifier, *, finishing=False):
        with self.lock:
            if identifier not in self.sessions:
                raise SourceError('实时采集任务不存在',404)
            original=self.sessions[identifier]
            if original['status'] not in ('active','draining'):
                return self._public(original)
            value=deepcopy(original)
            finishing=finishing or value['status']=='draining'
            process=self.processes.get(identifier)
            stopped_by_limit=False
            if time.time()-value['started_epoch'] >= value['duration_seconds']:
                self._terminate(identifier); stopped_by_limit=True
            exit_code=process.poll() if process is not None else None
            try:
                remaining=value['packet_limit']-value['accepted_packets']
                remaining_bytes=value['byte_limit']-value['accepted_bytes']
                if remaining<=0 or remaining_bytes<24:
                    self._terminate(identifier); value.update(status='completed',finished_at=now())
                else:
                    batch=read_pcap_batch(value['path'],value['cursor'],max_packets=min(value['batch_packets'],remaining),
                                          max_bytes=min(MAX_BATCH_BYTES,remaining_bytes),start_position=value['start_position'])
                    if batch['raw']:
                        source={'kind':'native_packet_capture' if value['mode']=='native' else 'continuous_pcap',
                                'capture_id':identifier,'path':value['path'],'interface':value['interface'],
                                'capture_filter':value['filter'],'snapshot_length':SNAPLEN if value['mode']=='native' else None,
                                'file_identity':{'device':batch['cursor']['dev'],'inode':batch['cursor']['inode']},
                                'capture_header_sha256':hashlib.sha256(bytes.fromhex(batch['cursor']['header_hex'])).hexdigest(),
                                'record_map':batch['records'],'notices':batch['notices'],
                                'collection_started_at':value['started_at'],
                                'authenticity':'local_process' if value['mode']=='native' else 'external_file_unattested'}
                        # Batch identity contains stable acquisition provenance;
                        # artifact.created_at records the ingestion observation. A
                        # crash before cursor commit reuses the same artifact.
                        artifact=self.app.traffic.ingest(batch['raw'],'pcap',identifier+'.pcap',source=source,
                                                       feed_id=identifier,parent_id=value['last_analysis_id'])
                        value.update(accepted_packets=value['accepted_packets']+len(batch['records']),
                                     accepted_bytes=value['accepted_bytes']+len(batch['raw']),
                                     analysis_count=value['analysis_count']+1,last_analysis_id=artifact['id'])
                    value.update(cursor=batch['cursor'],pending_bytes=batch['pending_bytes'],
                                 skipped_packets=value['skipped_packets']+batch['skipped_packets'],
                                 notices=(value['notices']+batch['notices'])[-40:],poll_count=value['poll_count']+1,
                                 last_poll_at=now(),error=None,error_code=None)
                    if stopped_by_limit or (value['mode']=='native' and exit_code is not None):
                        # Drain queued complete records before completing, without
                        # starting a new process or silently extending capture time.
                        has_more=bool(batch['cursor'] and batch['cursor']['offset']<batch['observed_bytes']-batch['pending_bytes'])
                        if not has_more:
                            value.update(status='stopped' if finishing else 'completed',finished_at=now())
                            if batch['pending_bytes']:
                                value['notices']=(value['notices']+[{'kind':'incomplete_packet','message':'采集结束时存在未完成包，保留为待补全字节，未作为完整证据提交。','bytes':batch['pending_bytes']}])[-40:]
                    if value['accepted_packets']>=value['packet_limit']:
                        self._terminate(identifier); value.update(status='completed',finished_at=now())
            except (CollectorError, ValueError, SourceError, OSError) as exc:
                value=deepcopy(original)
                value.update(error=str(exc)[:240],error_code=getattr(exc,'code','capture_read_failed'),last_poll_at=now())
                if isinstance(exc,ValueError) and not isinstance(exc,CollectorError):
                    value.update(status='attention',finished_at=now()); self._terminate(identifier)
            if value['mode']=='native' and exit_code not in (None,0) and not stopped_by_limit and not finishing:
                detail=self.stderr.get(identifier,'').strip()[:400]
                value.update(status='attention',finished_at=now(),error='捕获工具退出：'+(detail or str(exit_code)),
                             error_code='permission_denied' if any(t in detail.lower() for t in ('permission denied','operation not permitted')) else 'capture_exit')
            self._save(value)
            return self._public(value)

    def control(self, identifier, action):
        if action=='poll':
            return self.poll(identifier)
        with self.lock:
            if identifier not in self.sessions:
                raise SourceError('实时采集任务不存在',404)
            if action not in ('pause','resume','stop'):
                raise ValueError('不支持的实时采集操作')
            value=deepcopy(self.sessions[identifier])
            if action=='resume':
                if value['mode']=='native':
                    raise ValueError('原生捕获停止后请新建任务；系统不自动重启或覆盖原始抓包')
                if value['accepted_packets']>=value['packet_limit'] or value['accepted_bytes']>=value['byte_limit']:
                    raise ValueError('本任务已达到总量限额，请归档后新建任务')
                if sum(s['status']=='active' for sid,s in self.sessions.items() if sid!=identifier)>=2:
                    raise ValueError('最多同时运行 2 个采集任务')
                value.update(status='active',started_epoch=time.time(),started_at=now(),finished_at=None,error=None,error_code=None)
            else:
                if value['mode']=='native' and value['status'] in ('active','draining'):
                    self._terminate(identifier)
                    # Stop the producer immediately, then drain complete packets
                    # in bounded transactions through the normal worker.
                    value.update(status='draining',error=None,error_code=None)
                    self._save(value)
                    return self.poll(identifier, finishing=True)
                value.update(status='paused' if action=='pause' and value['mode']=='pcap_tail' else 'stopped',finished_at=now())
            self._save(value)
            return self._public(value)

    def start(self):
        if self.thread and self.thread.is_alive():
            return
        self.stop_event.clear()
        def work():
            while not self.stop_event.wait(0.5):
                with self.lock:
                    due=[s['id'] for s in self.sessions.values() if s['status'] in ('active','draining')]
                for identifier in due:
                    if self.stop_event.is_set():
                        break
                    try:
                        with self.lock:
                            last=self.sessions[identifier].get('last_poll_at')
                            from .traffic import _stamp
                            seconds=time.time()-(_stamp(last) or 0)
                            interval=self.sessions[identifier]['poll_seconds']
                        if seconds>=interval:
                            self.poll(identifier)
                    except (ValueError,SourceError,OSError):
                        continue
        self.thread=threading.Thread(target=work,daemon=True,name='traffic-packet-capture')
        self.thread.start()

    def close(self):
        self.stop_event.set()
        with self.lock:
            for identifier in list(self.processes):
                self._terminate(identifier)
                if self.sessions.get(identifier,{}).get('status') in ('active','draining'):
                    value=deepcopy(self.sessions[identifier])
                    value.update(status='attention',error='服务已关闭，捕获进程已停止；未自动重新启动。',error_code='service_closed',finished_at=now())
                    self._save(value)
        if self.thread:
            self.thread.join(timeout=5)
