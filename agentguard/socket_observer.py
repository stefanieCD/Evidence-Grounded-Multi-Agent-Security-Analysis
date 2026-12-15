"""Bounded OS socket observations without capture privileges or packet claims."""
from copy import deepcopy
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import time
import uuid

from .engine import now
from .security import digest
from .sources import SourceError

MAX_OUTPUT=2*1024*1024
MAX_RECORDS=1000
IDENT=re.compile('[a-f0-9]{16}\\Z')


def validate_state(ident, s, pending=False):
    """Reject damaged checkpoints before using their observations or counters."""
    from .traffic_engine import _structured_row
    from .traffic import _stamp
    if (not isinstance(s,dict) or not IDENT.fullmatch(ident) or s.get('id')!=ident or
        s.get('mode')!='socket_observation' or s.get('status') not in ('running','paused','completed','attention')):
        raise ValueError('session invalid')
    if validate(s['config'])!=s['config']:raise ValueError('config not normalized')
    if not isinstance(s['deadline'],(int,float)) or not math.isfinite(s['deadline']):raise ValueError('deadline invalid')
    for name in ('created_at','started_at'):
        if not isinstance(s[name],str) or _stamp(s[name]) is None:raise ValueError('timestamp invalid')
    if s['last_poll_at'] is not None and (not isinstance(s['last_poll_at'],str) or _stamp(s['last_poll_at']) is None):
        raise ValueError('poll timestamp invalid')
    if not isinstance(s['notices'],list) or len(s['notices'])>20 or not isinstance(s['coverage'],dict):raise ValueError('coverage invalid')
    rows,keys=s['records'],s['open_keys']
    if not isinstance(rows,list) or len(rows)>MAX_RECORDS or not isinstance(keys,list) or len(keys)>MAX_RECORDS:
        raise ValueError('record bounds invalid')
    if any(not isinstance(k,str) or not re.fullmatch('[a-f0-9]{64}',k) for k in keys):raise ValueError('connection keys invalid')
    for i,row in enumerate(rows):
        _structured_row(row,'socket_observation')
        key=digest(sorted(((row['src_ip'],row['src_port']),(row['dst_ip'],row['dst_port']))))
        if row['observation_id']!=digest([ident,key,i]):raise ValueError('observation identity invalid')
    for name in ('observation_count','connection_count','current_connections','poll_count','duplicate_observations'):
        if type(s[name]) is not int or s[name]<0:raise ValueError('counter invalid')
    if s['observation_count']!=len(rows) or s['connection_count']!=len(rows):raise ValueError('record counters differ')
    if s['last_analysis_id'] is not None and not IDENT.fullmatch(s['last_analysis_id']):raise ValueError('analysis invalid')
    if s.get('pending') is not None:
        if pending:raise ValueError('recursive journal')
        validate_state(ident,s['pending'],pending=True)
        if s['pending']['config']!=s['config'] or s['pending']['records'][:len(rows)]!=rows:
            raise ValueError('journal differs from committed prefix')


def executable():
    return next((p for p in ('/usr/sbin/lsof','/usr/bin/lsof','/bin/lsof') if os.path.isfile(p) and os.access(p,os.X_OK)),None)


def endpoint(value):
    host,port=value.rsplit(':',1)
    host=host.strip('[]')
    address=str(ipaddress.ip_address(host))
    if not port.isdigit() or not 1<=int(port)<=65535:
        raise ValueError('invalid endpoint')
    return address,int(port)


def parse_lsof(raw, hosts, ports):
    """Parse only process/file field records; caller keeps only scoped endpoints."""
    if len(raw)>MAX_OUTPUT:
        raise ValueError('连接观测输出超过 2 MiB，未提交本轮')
    pid,name=None,''
    result={}
    for line in raw.decode('utf-8','replace').splitlines():
        fields=line.split('\0')
        if not fields or not fields[0]:continue
        if fields[0].startswith('p'):
            pid=int(fields[0][1:]) if fields[0][1:].isdigit() else None
            name=next((v[1:] for v in fields if v.startswith('c')),'')[:80]
            continue
        if not fields[0].startswith('f') or not pid or 'PTCP' not in fields or 'TST=ESTABLISHED' not in fields:continue
        address=next((v[1:] for v in fields if v.startswith('n')),'')
        if '->' not in address:continue
        try:
            left,right=(endpoint(v) for v in address.split('->',1))
        except ValueError:continue
        if hosts and left[0] not in hosts and right[0] not in hosts:continue
        if ports and left[1] not in ports and right[1] not in ports:continue
        key=digest(sorted((left,right)))
        row=result.setdefault(key,{'src_ip':left[0],'src_port':left[1],'dst_ip':right[0],'dst_port':right[1],
                                   'protocol':'TCP','local_processes':[]})
        process={'pid':pid,'name':name,'fd':fields[0][1:][:20]}
        if process not in row['local_processes'] and len(row['local_processes'])<16:row['local_processes'].append(process)
    return result


def observe(hosts, ports):
    binary=executable()
    if not binary or not hasattr(os,'getuid'):
        raise ValueError('本系统没有可用的 lsof 连接观测工具')
    command=[binary,'-nP','-a','-u',str(os.getuid()),'-iTCP','-sTCP:ESTABLISHED','-F0pcfPnT']
    # Bound both output files and time; never interpolate a filter into a shell.
    with tempfile.TemporaryFile() as output,tempfile.TemporaryFile() as error:
        child=subprocess.Popen(command,stdout=output,stderr=error,stdin=subprocess.DEVNULL,close_fds=True,
                               env={'PATH':'/usr/bin:/bin:/usr/sbin:/sbin','LANG':'C','LC_ALL':'C'})
        deadline=time.monotonic()+5
        try:
            while child.poll() is None:
                if time.monotonic()>deadline or os.fstat(output.fileno()).st_size>MAX_OUTPUT or os.fstat(error.fileno()).st_size>65536:
                    raise ValueError('连接观测超时或输出超限；未提交本轮')
                time.sleep(.02)
            if child.returncode not in (0,1):raise ValueError('操作系统连接观测失败；未提交本轮')
            error.seek(0)
            warnings=error.read(65536)
            if child.returncode==1 and warnings.strip():
                raise ValueError('无法完整读取连接列表；未将失败视作连接已关闭')
            output.seek(0)
            rows=parse_lsof(output.read(MAX_OUTPUT+1),hosts,ports)
            return rows, bool(warnings.strip())
        finally:
            if child.poll() is None:
                child.terminate()
                try:child.wait(timeout=1)
                except subprocess.TimeoutExpired:child.kill();child.wait(timeout=1)


class SocketObserverManager:
    def __init__(self,app,writer):
        self.app,self.write=app,writer
        self.path=app.data_dir.resolve()/'socket-observers.json'
        self.lock=threading.RLock()
        self.stop_event=threading.Event()
        self.worker=None
        self.sessions={}
        self.recovery_notices=[]
        if self.path.exists():
            try:
                if self.path.stat().st_size>4*1024*1024:raise ValueError('state too large')
                state=json.loads(self.path.read_text())
                if not isinstance(state,dict) or len(state)>8:raise ValueError('state invalid')
                for ident,s in state.items():
                    validate_state(ident,s)
                    if s['status']=='running':
                        s.update(status='attention',error='服务中断，观测存在缺口。确认后可恢复；恢复时重新观察当前连接。',error_code='restart_gap',open_keys=[])
                self.sessions=state
                self.write(self.path,state)
            except (OSError,ValueError,KeyError,TypeError):
                self.sessions={}
                self.recovery_notices=['连接观测状态无法校验，原文件保留，自动观测已停用。']

    @staticmethod
    def public(s):
        return deepcopy({k:v for k,v in s.items() if k not in ('records','open_keys','pending')})

    def status(self):
        with self.lock:
            return {'sessions':[self.public(s) for s in self.sessions.values()],
                    'recovery_notices':list(self.recovery_notices),
                    'capabilities':{'socket_observation_available':bool(executable() and hasattr(os,'getuid')),
                        'socket_observation':{'available':bool(executable() and hasattr(os,'getuid')),
                            'reason':'只读当前用户可见的 TCP 连接及进程，不读取数据包；轮询间隙的短连接可能遗漏。'}}}

    def create(self,payload):
        config=validate(payload)
        if not self.status()['capabilities']['socket_observation_available']:raise SourceError('本机不支持免权限连接观测',409)
        with self.lock:
            if self.recovery_notices:raise SourceError(self.recovery_notices[0],409)
            for s in self.sessions.values():
                if s['config']==config and s['status']=='running':return self.public(s)
            if len(self.sessions)>=8:raise ValueError('最多保留 8 个连接观测任务')
            if sum(s['status']=='running' for s in self.sessions.values())>=2:raise ValueError('最多同时运行 2 个连接观测任务')
            ident=uuid.uuid4().hex[:16]
            s={'id':ident,'mode':'socket_observation','status':'running','config':config,'created_at':now(),
               'started_at':now(),'deadline':time.time()+config['duration_seconds'],'last_poll_at':None,
               'last_analysis_id':None,'observation_count':0,'connection_count':0,'current_connections':0,
               'poll_count':0,'duplicate_observations':0,'records':[],'open_keys':[],'error':None,'error_code':None,
               'coverage':{'kind':'OS socket observations','packets_available':False,'byte_counts_available':False,
                           'process_scope':'current OS user','network_scope_verified':False,'short_connections_may_be_missed':True},
               'notices':[],'pending':None}
            state={**self.sessions,ident:s};self.write(self.path,state);self.sessions=state
            return self.public(s)

    def control(self,ident,action):
        if action=='poll':return self.poll(ident)
        with self.lock:
            if ident not in self.sessions:raise SourceError('连接观测任务不存在',404)
            s=deepcopy(self.sessions[ident])
            if action in ('stop','pause'):
                if s.get('pending'):
                    s=deepcopy(s['pending'])
                    self._publish(s)
                s['status']='completed' if action=='stop' else 'paused'
            elif action=='resume':
                if s['status']=='running':return self.public(s)
                if s['status']=='completed':raise ValueError('已完成任务不可恢复，请创建新观测任务')
                if sum(v['status']=='running' for k,v in self.sessions.items() if k!=ident)>=2:raise ValueError('最多同时运行 2 个连接观测任务')
                s.update(status='running',deadline=time.time()+s['config']['duration_seconds'],error=None,error_code=None,open_keys=[])
                s['notices']=(s['notices']+[{'message':'恢复后重新观察当前连接，暂停期间可能存在遗漏。','timestamp':now()}])[-20:]
            else:raise ValueError('不支持的连接观测操作')
            state={**self.sessions,ident:s};self.write(self.path,state);self.sessions=state
            return self.public(s)

    def poll(self,ident):
        with self.lock:
            if ident not in self.sessions:raise SourceError('连接观测任务不存在',404)
            s=deepcopy(self.sessions[ident])
            if s['status']!='running':return self.public(s)
            if s.get('pending'):
                proposed=deepcopy(s['pending'])
                proposed.update(status='running',deadline=s['deadline'],error=None,error_code=None,pending=None)
                try:
                    self._publish(proposed)
                    state={**self.sessions,ident:proposed};self.write(self.path,state);self.sessions=state
                    return self.public(proposed)
                except (ValueError,OSError,SourceError) as error:
                    s.update(status='attention',error=str(error)[:240],error_code='pending_commit_failed')
                    state={**self.sessions,ident:s};self.write(self.path,state);self.sessions=state
                    return self.public(s)
            if time.time()>s['deadline']:s['status']='completed'
            else:
                try:
                    observed,warnings=observe(s['config']['hosts'],s['config']['ports'])
                    if len(observed)>MAX_RECORDS:raise ValueError('连接观测数量超出 1000，未提交本轮')
                    fresh=[k for k in observed if k not in s['open_keys']]
                    if len(s['records'])+len(fresh)>MAX_RECORDS:raise ValueError('本任务达到 1000 条观测记录上限，请新建限定范围的观测任务')
                    stamp=now()
                    for key in sorted(fresh):
                        row={'kind':'socket_observation','observation_id':digest([ident,key,len(s['records'])]),'observed_at':stamp,**observed[key]}
                        s['records'].append(row)
                    open_keys=sorted(set(observed).union(s['open_keys']) if warnings else observed)
                    if len(open_keys)>MAX_RECORDS:raise ValueError('部分可见性下连接去重范围超限；未提交本轮')
                    s.update(open_keys=open_keys,last_poll_at=stamp,poll_count=s['poll_count']+1,
                             observation_count=len(s['records']),connection_count=len(s['records']),current_connections=len(observed),
                             duplicate_observations=s['duplicate_observations']+len(observed)-len(fresh),error=None,error_code=None)
                    if warnings:s['notices']=(s['notices']+[{'message':'本轮连接列表可能不完整，保留既有连接去重记录；当前连接数只是已观察到的下限。','timestamp':stamp}])[-20:]
                    if fresh:
                        # Freeze the actual observed timestamps BEFORE publishing
                        # an artifact. Retrying a lost commit reuses these bytes.
                        journal=deepcopy(self.sessions[ident]);journal['pending']=deepcopy(s)
                        state={**self.sessions,ident:journal};self.write(self.path,state);self.sessions=state
                        self._publish(s)
                except (ValueError,OSError,SourceError,subprocess.SubprocessError) as error:
                    # No partially updated counters/cursors are committed on failure.
                    s=deepcopy(self.sessions[ident]);s.update(status='attention',last_poll_at=now(),error=str(error)[:240],error_code='observation_failed')
            state={**self.sessions,ident:s};self.write(self.path,state);self.sessions=state
            return self.public(s)

    def _publish(self,s):
        raw=('\n'.join(json.dumps(r,ensure_ascii=False,sort_keys=True) for r in s['records'])+'\n').encode()
        artifact=self.app.traffic.ingest(raw,'socket_observation','os-socket-observations.jsonl',
            source={'kind':'socket_observation','capture_id':s['id'],'socket_observer_id':s['id'],
                    'config':s['config'],'observer':'lsof-current-user-established-tcp',
                    'coverage':s['coverage'],'created_at':s['created_at']},parent_id=s['last_analysis_id'])
        s['last_analysis_id']=artifact['id']
        s['pending']=None

    def start(self):
        if self.worker and self.worker.is_alive():return
        self.stop_event.clear()
        def work():
            while not self.stop_event.wait(1):
                with self.lock:
                    from .traffic import _stamp
                    due=[s['id'] for s in self.sessions.values() if s['status']=='running' and
                         (s['last_poll_at'] is None or time.time()-(_stamp(s['last_poll_at']) or 0)>=s['config']['poll_seconds'])]
                for ident in due:
                    if self.stop_event.is_set():break
                    try:self.poll(ident)
                    except (OSError,ValueError,SourceError):pass
        self.worker=threading.Thread(target=work,daemon=True,name='os-socket-observer');self.worker.start()

    def close(self):
        self.stop_event.set()
        if self.worker:self.worker.join(timeout=7)


def validate(payload):
    if not isinstance(payload,dict) or set(payload)-{'mode','hosts','ports','protocol','duration_seconds','poll_seconds'} or payload.get('mode')!='socket_observation':
        raise ValueError('连接观测参数无效')
    hosts,ports=payload.get('hosts',[]),payload.get('ports',[])
    if not isinstance(hosts,list) or len(hosts)>8 or not isinstance(ports,list) or len(ports)>8:
        raise ValueError('最多指定 8 个 IP 和 8 个端口')
    if any(not isinstance(h,str) or '%' in h for h in hosts):raise ValueError('只接受明确 IP 地址')
    hosts=sorted(set(str(ipaddress.ip_address(h)) for h in hosts))
    if any(type(p) is not int or not 1<=p<=65535 for p in ports):raise ValueError('端口须为 1—65535 整数')
    ports=sorted(set(ports))
    if not hosts and not ports:raise ValueError('请至少限定一个 IP 或端口')
    duration,poll=payload.get('duration_seconds',120),payload.get('poll_seconds',2)
    if type(duration) is not int or not 1<=duration<=600 or type(poll) is not int or not 1<=poll<=10:
        raise ValueError('观测时长 1—600 秒，间隔 1—10 秒')
    if payload.get('protocol','tcp') not in ('tcp','any'):raise ValueError('连接观测仅支持 TCP')
    return {'mode':'socket_observation','hosts':hosts,'ports':ports,'protocol':'tcp','duration_seconds':duration,'poll_seconds':poll}
