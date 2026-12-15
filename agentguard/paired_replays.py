"""Durable delivery of independently captured, pinned host/network evidence.

Original event times are untouched. The delivery journal is separate from the
joint-case model reservation journal; a lost file/HTTP acknowledgement can
repeat delivery but cannot allocate another dataset session or model identity.
"""
from copy import deepcopy
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import stat
import threading
import time
import uuid

from .engine import now
from .security import digest
from .sources import SourceError

ID=re.compile(r'[a-f0-9]{16}\Z')
MAX_SESSIONS=3


def _sha(value):return hashlib.sha256(value).hexdigest()


def _int(data,key,default,low,high):
    value=data.get(key,default)
    if type(value) is not int or not low<=value<=high:raise ValueError('%s 须为 %s—%s 的整数'%(key,low,high))
    return value


class PairedReplayManager:
    def __init__(self,app,writer):
        self.app,self.writer=app,writer
        self.path=app.data_dir.resolve()/'paired-replays.json'
        self.inputs=app.data_dir.resolve().parent/(app.data_dir.resolve().name+'-paired-inputs')
        self.lock=threading.RLock();self.tick_lock=threading.RLock()
        self.stop=threading.Event();self.worker=None
        self.state={'schema_version':1,'sessions':{}};self.recovery_notices=[]
        if self.path.exists():
            try:
                if self.path.stat().st_size>2*1024*1024:raise ValueError('state too large')
                state=json.loads(self.path.read_text());self._validate(state);self.state=state
            except (ValueError,TypeError,KeyError,OSError):
                self.recovery_notices=['公开配对投递状态校验失败；原文件保留，未重新建立来源或模型任务。']

    def _validate(self,state):
        from .paired_data import load_dataset
        if not isinstance(state,dict) or set(state)!={'schema_version','sessions'} or state['schema_version']!=1 or not isinstance(state['sessions'],dict) or len(state['sessions'])>MAX_SESSIONS:raise ValueError('invalid state')
        datasets=set()
        for ident,s in state['sessions'].items():
            if (not isinstance(s,dict) or not ID.fullmatch(ident) or s.get('id')!=ident or s.get('status') not in ('active','paused','completed','attention')
                or s.get('stage') not in ('queued','delivering','waiting_windows','waiting_review','completed','attention')
                or s.get('mode') not in ('api','demo') or not ID.fullmatch(s['source_id']) or not isinstance(s['source_token'],str) or not 20<=len(s['source_token'])<=200
                or s['dataset_id'] in datasets or s['path']!=str(self.inputs/ident/'network.jsonl')):raise ValueError('invalid session')
            datasets.add(s['dataset_id'])
            loaded=load_dataset(s['dataset_id'])
            if loaded['metadata']!=s['metadata'] or digest(loaded)!=s['dataset_digest']:raise ValueError('dataset changed')
            _int(s,'batch_interval_seconds',5,1,60);_int(s,'max_auto_runs',3,2,6)
            if not isinstance(s['budget_cny'],(int,float)) or isinstance(s['budget_cny'],bool) or not math.isfinite(s['budget_cny']) or not 0<=s['budget_cny']<=.5 or s['mode']=='api' and s['budget_cny']<=0:raise ValueError('invalid budget')
            expected=loaded['rounds'][:s['max_auto_runs']]
            if s['rounds']!=expected or not 1<=len(expected)<=6:raise ValueError('invalid rounds')
            if type(s['round_index']) is not int or not 0<=s['round_index']<=len(expected) or s['phase'] not in ('network','windows','review','done'):raise ValueError('invalid cursor')
            if s['round_index']==len(expected) and s['phase']!='done':raise ValueError('invalid completion')
            for k in ('windows_delivered','traffic_delivered','duplicate_records','windows_duplicates','network_duplicates','cursor','review_baseline'):
                if type(s[k]) is not int or s[k]<0:raise ValueError('invalid count')
            if s['cursor']!=2*s['round_index']+(1 if s['phase']=='windows' else 2 if s['phase']=='review' else 0):raise ValueError('invalid delivery cursor')
            if s['total_batches']!=2*len(expected) or type(s['resources_ready']) is not bool:raise ValueError('invalid resource state')
            if not isinstance(s['next_due'],(int,float)) or not math.isfinite(s['next_due']) or s['next_due']<0:raise ValueError('invalid time')
            if not isinstance(s['timeline'],list) or len(s['timeline'])>100:raise ValueError('invalid timeline')
            ack=s.get('delivery_ack')
            if ack is not None and (not isinstance(ack,dict) or ack.get('round')!=s['round_index'] or type(ack.get('baseline_runs')) is not int or type(ack.get('new_evidence')) is not int or not ack.get('released')):
                raise ValueError('invalid delivery acknowledgement')
            if s['phase']=='review' and ack is None:raise ValueError('missing delivery acknowledgement')
            if s['resources_ready'] and (not ID.fullmatch(s['feed_id']) or not ID.fullmatch(s['watch_id'])):raise ValueError('missing source references')
            pending=s.get('pending')
            if pending is not None:
                if s['phase']!='network' or set(pending)!={'offset','prefix_sha256','chunk_sha256'} or type(pending['offset']) is not int or not 0<=pending['offset']<=2*1024*1024 or any(not re.fullmatch('[a-f0-9]{64}',pending[k]) for k in ('prefix_sha256','chunk_sha256')):raise ValueError('invalid file transaction')

    def _save(self,state):
        self.writer(self.path,state);self.state=state

    def _change(self,ident,update):
        with self.lock:
            state=deepcopy(self.state);update(state['sessions'][ident]);self._save(state)

    @staticmethod
    def _event(s,kind,message,**extra):
        s['updated_at']=now();s['timeline']=(s['timeline']+[{'timestamp':s['updated_at'],'kind':kind,'message':message,**extra}])[-100:]

    def _watch(self,s):
        return next((w for w in self.app.joint_cases.list()['watches'] if w['id']==s['watch_id']),None) if s.get('watch_id') else None

    def _public(self,s):
        result=deepcopy({k:v for k,v in s.items() if k not in ('source_token','pending','rounds','dataset_digest','path','review_baseline')})
        watch=self._watch(s) or {}
        active=self.app.get_run(watch['active_run_id']) if watch.get('active_run_id') else None
        model_calls=watch.get('stats',{}).get('model_calls',0)+(active or {}).get('metrics',{}).get('model_calls',0)
        result.update(traffic_unit=s['metadata'].get('traffic_unit','records'),awaiting_review=s['phase']=='review',
            active_run_id=watch.get('active_run_id'),model_calls=model_calls,
            auto_runs=watch.get('stats',{}).get('auto_runs',0),case_count=len(watch.get('cases',[])),
            latest_run_id=next((c.get('latest_run_id') for c in reversed(watch.get('cases',[])) if c.get('latest_run_id')),None),
            next_delivery_at=None,original_event_time=s['metadata'].get('original_event_time'))
        return result

    def list(self):
        from .paired_data import catalog
        with self.lock:
            return {'datasets':catalog()['datasets'],'sessions':[self._public(s) for s in self.state['sessions'].values()],
                    'recovery_notices':list(self.recovery_notices),'limits':{'max_sessions':MAX_SESSIONS,'max_auto_runs':6,'per_run_budget_cny':.5}}

    def get(self,ident):
        with self.lock:
            if ident not in self.state['sessions']:raise SourceError('公开配对投递不存在',404)
            return self._public(self.state['sessions'][ident])

    def create(self,payload):
        from .paired_data import load_dataset
        allowed={'dataset_id','mode','batch_interval_seconds','max_auto_runs','budget_cny'}
        if not isinstance(payload,dict) or set(payload)-allowed:raise ValueError('公开配对投递参数无效')
        loaded=load_dataset(payload.get('dataset_id'));metadata=loaded['metadata']
        mode=payload.get('mode','demo')
        if mode not in ('api','demo'):raise ValueError('请选择 API 或本地规则模式')
        interval=_int(payload,'batch_interval_seconds',5,1,60);maximum=_int(payload,'max_auto_runs',3,2,6)
        budget=payload.get('budget_cny',.5 if mode=='api' else 0)
        if isinstance(budget,bool) or not isinstance(budget,(int,float)) or not math.isfinite(budget) or not 0<=budget<=.5 or mode=='api' and budget<=0:raise ValueError('每轮模型预算须大于0且不超过0.5元')
        if mode=='api' and not self.app.collaboration_status()['api_available']:raise ValueError('真实模型尚不可用，请检查配置或累计预算')
        with self.tick_lock:
            with self.lock:
                if self.recovery_notices:raise SourceError(self.recovery_notices[0],409)
                for s in self.state['sessions'].values():
                    if s['dataset_id']==metadata['id']:return {'session':self._public(s),'duplicate':True}
                if len(self.state['sessions'])>=MAX_SESSIONS:raise ValueError('最多保留3个公开配对投递任务')
                ident=uuid.uuid4().hex[:16];rounds=deepcopy(loaded['rounds'][:maximum])
                if not 2<=len(rounds)<=6:raise ValueError('配对数据须含至少两轮独立网络及主机证据')
                s={'id':ident,'dataset_id':metadata['id'],'title':metadata['title'],'metadata':metadata,'dataset_digest':digest(loaded),
                   'source_id':uuid.uuid4().hex[:16],'source_token':secrets.token_urlsafe(32),'feed_id':None,'watch_id':None,'resources_ready':False,
                   'path':str(self.inputs/ident/'network.jsonl'),'mode':mode,'batch_interval_seconds':interval,'max_auto_runs':maximum,'budget_cny':float(budget) if mode=='api' else 0,
                   'status':'active','stage':'queued','phase':'network','rounds':rounds,'round_index':0,'pending':None,
                   'cursor':0,'total_batches':len(rounds)*2,'windows_delivered':0,'traffic_delivered':0,'windows_duplicates':0,'network_duplicates':0,'duplicate_records':0,
                   'created_at':now(),'updated_at':now(),'last_delivery_at':None,'next_due':0,'last_error':None,'timeline':[],'review_baseline':0,
                   'selected_rounds':len(rounds),'available_rounds':len(loaded['rounds']),'delivery_ack':None}
                self._event(s,'created','实时分批投递公开同场景的独立传感器记录；保留原始时间，随后运行新的分析任务。')
                state=deepcopy(self.state);state['sessions'][ident]=s;self._save(state)
            try:self._resources(ident)
            except (OSError,ValueError,SourceError) as exc:self._attention(ident,str(exc))
            return {'session':self.get(ident),'duplicate':False}

    def _safe_directory(self,s):
        self.inputs.mkdir(exist_ok=True,mode=0o700)
        folder=Path(s['path']).parent
        if self.inputs.is_symlink() or self.inputs.resolve()!=self.inputs:raise ValueError('投递目录不是独立本地目录')
        folder.mkdir(exist_ok=True,mode=0o700)
        if folder.is_symlink() or folder.resolve()!=folder:raise ValueError('投递目录发生变化')
        return folder

    def _resources(self,ident):
        with self.lock:s=deepcopy(self.state['sessions'][ident])
        self._safe_directory(s);path=Path(s['path'])
        if not path.exists():
            if s['resources_ready'] or s['cursor']:raise ValueError('已有投递文件缺失；未重建或重置游标')
            fd=os.open(str(path),os.O_CREAT|os.O_EXCL|os.O_WRONLY|getattr(os,'O_NOFOLLOW',0),0o600);os.close(fd)
        self.app.sources.create_public({'name':'公开配对 · '+s['title'][:60],'kind':'http','format':'windows_event'},s['metadata'],source_id=s['source_id'],token=s['source_token'])
        feed=self.app.traffic.create_public_feed(s['path'],s['metadata'])
        watch=self.app.joint_cases.create({'traffic_feed_id':feed['id'],'windows_source_ids':[s['source_id']],
            'network_scope':'public-paired:'+s['dataset_id'],'mode':s['mode'],'max_auto_runs':s['max_auto_runs'],
            'budget_cny':s['budget_cny'],'max_calls':12,'max_parallel':3,'deadline_seconds':180})['watch']
        if s['resources_ready'] and (s['feed_id']!=feed['id'] or s['watch_id']!=watch['id']):raise ValueError('配对接入标识发生变化')
        self._change(ident,lambda x:x.update(feed_id=feed['id'],watch_id=watch['id'],resources_ready=True))

    def _append(self,ident,raw):
        with self.lock:s=deepcopy(self.state['sessions'][ident])
        self._safe_directory(s)
        fd=os.open(s['path'],os.O_RDWR|getattr(os,'O_NOFOLLOW',0))
        try:
            info=os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_size>2*1024*1024:raise ValueError('投递文件不安全或超限')
            current=os.read(fd,2*1024*1024+1)
            pending=s['pending']
            if pending is None:
                pending={'offset':len(current),'prefix_sha256':_sha(current),'chunk_sha256':_sha(raw)}
                self._change(ident,lambda x:x.update(pending=pending))
            offset=pending['offset']
            if _sha(raw)!=pending['chunk_sha256'] or _sha(current[:offset])!=pending['prefix_sha256'] or len(current)<offset or not raw.startswith(current[offset:]):raise ValueError('投递文件与持久化批次不一致；保留原证据并停止追加')
            missing=raw[len(current)-offset:]
            os.lseek(fd,0,os.SEEK_END)
            while missing:
                written=os.write(fd,missing)
                if written<=0:raise OSError('incomplete append')
                missing=missing[written:]
            os.fsync(fd)
        finally:os.close(fd)

    def _attention(self,ident,message):
        def update(s):
            s.update(status='attention',stage='attention',last_error=message[:300]);self._event(s,'attention',message[:300])
        self._change(ident,update)

    def _advance(self,ident):
        from .paired_data import load_dataset
        with self.lock:s=deepcopy(self.state['sessions'][ident])
        if s['status']!='active' or time.time()<s['next_due']:return
        if not s['resources_ready']:self._resources(ident);s=deepcopy(self.state['sessions'][ident])
        watch=self._watch(s)
        if not watch:raise ValueError('关联案件跟踪丢失')
        if watch['status']=='attention':raise ValueError('联合复核需处理：'+str(watch.get('last_error')))
        if watch['status']=='paused':return
        if s['phase']=='review':
            # Evidence can arrive while a previous run finishes; wait for the
            # durable queue, not an animation timer or a guessed model duration.
            if watch.get('reserved_run_id') or any(c.get('pending_revisions') for c in watch['cases']):return
            ack=s.get('delivery_ack')
            if not ack or not ack.get('released'):raise ValueError('当前主机与流量批次未完成联合扫描确认')
            if ack['new_evidence']>0 and watch['stats']['auto_runs']<=ack['baseline_runs']:return
            if not any(c.get('latest_run_id') for c in watch['cases']):raise ValueError('复核任务没有封存结果')
            def reviewed(x):
                x['round_index']+=1;x.update(next_due=time.time()+x['batch_interval_seconds'],last_error=None,delivery_ack=None)
                if x['round_index']==len(x['rounds']):x.update(status='completed',stage='completed',phase='done')
                elif watch['status']=='exhausted':x.update(status='attention',stage='attention',last_error='本次协作次数已用尽，剩余公开记录未投递。',phase='network')
                else:x.update(stage='delivering',phase='network')
                self._event(x,'round_reviewed','本轮网络与主机证据已归案并完成复核；封存结果保留模型恢复、降级与未解决问题。',round=x['round_index'],model_calls=watch['stats']['model_calls'])
            self._change(ident,reviewed);return
        if s['phase']=='network' and watch.get('reserved_run_id'):return
        if s['phase']=='network' and watch['status']=='exhausted':raise ValueError('协作次数已用尽，未继续投递或绕过上限')
        loaded=load_dataset(s['dataset_id'])
        if digest(loaded)!=s['dataset_digest']:raise ValueError('公开配对原始材料发生变化')
        group=s['rounds'][s['round_index']]
        if s['phase']=='network':
            current_feed=next((f for f in self.app.traffic.list()['feeds'] if f['id']==s['feed_id']),None)
            if not current_feed or current_feed['status']!='active':
                raise ValueError('配对流量来源未处于接入状态；本轮未确认投递，请先恢复来源')
            barrier=self.app.joint_cases.begin_delivery(s['watch_id'],ident,s['round_index'],source_token=s['source_token'])
            rows=[loaded['traffic'][i-1] for i in group['traffic_indices']]
            raw=('\n'.join(r['raw'] for r in rows)+'\n').encode()
            if not s['pending']:
                self._change(ident,lambda x:x.update(review_baseline=barrier['delivery']['baseline_runs']))
            self._append(ident,raw)
            feed=self.app.traffic.poll(s['feed_id'])
            if feed.get('error'):raise ValueError(feed['error'])
            if feed['status']!='active' or feed.get('pending_bytes') or not feed.get('last_analysis_id'):
                raise ValueError('配对流量尚未完整入库；保留当前批次断点')
            def sent(x):
                x.update(pending=None,phase='windows',stage='waiting_windows',cursor=x['cursor']+1,
                    traffic_delivered=feed['accepted_records'],network_duplicates=feed['duplicate_records'],
                    duplicate_records=feed['duplicate_records']+x['windows_duplicates'],last_delivery_at=now(),next_due=time.time()+x['batch_interval_seconds'])
                self._event(x,'traffic_delivered','独立网络传感器的原始记录已到达，等待同场景 Windows 日志匹配。',analysis_id=feed['last_analysis_id'],records=len(rows))
            self._change(ident,sent)
        elif s['phase']=='windows':
            rows=[loaded['windows'][i-1] for i in group['windows_indices']]
            receipt=self.app.sources.ingest_public(s['source_id'],s['source_token'],
                {'batch_id':'paired-%s-%s'%(ident,s['round_index']),'events':[r['event'] for r in rows]},[r['origin'] for r in rows],loaded['metadata'])
            acknowledged=self.app.joint_cases.end_delivery(s['watch_id'],ident,s['round_index'],source_token=s['source_token'])['delivery']
            if not acknowledged.get('released'):raise ValueError('本轮主机及流量尚未通过联合扫描确认')
            if acknowledged['new_evidence']==0 and not acknowledged.get('pending_revisions') and not self._watch(s).get('cases'):
                raise ValueError('本批原始记录没有匹配到联合案件；保留来源，不生成虚构关联或模型调用')
            source=self.app.sources.get(s['source_id'])
            def sent(x):
                x.update(phase='review',stage='waiting_review',cursor=x['cursor']+1,windows_delivered=source['stats']['parsed_records'],
                    windows_duplicates=source['stats']['duplicate_records'],duplicate_records=x['network_duplicates']+source['stats']['duplicate_records'],
                    last_delivery_at=now(),next_due=0,delivery_ack=deepcopy(acknowledged))
                self._event(x,'windows_delivered','公开 Windows/Sysmon 事件已提交接收凭据；自动匹配已有流量，追加证据并触发交叉复核。',analysis_id=receipt.get('analysis_id'),records=len(rows))
            self._change(ident,sent)

    def tick(self):
        if not self.tick_lock.acquire(False):return
        try:
            for ident in list(self.state['sessions']):
                try:self._advance(ident)
                except (OSError,ValueError,KeyError,TypeError) as exc:
                    try:self._attention(ident,str(exc))
                    except OSError:pass
        finally:self.tick_lock.release()

    def control(self,ident,action):
        if action not in ('pause','resume'):raise ValueError('配对投递操作无效')
        with self.tick_lock,self.lock:
            if ident not in self.state['sessions']:raise SourceError('配对投递不存在',404)
            s=self.state['sessions'][ident]
            if s['status']=='completed':return {'session':self._public(s)}
            if action=='resume':
                watch=self._watch(s)
                if watch and watch['status']=='attention':raise ValueError('请先处理案件运行；不会重复未知计费请求')
                if watch and watch['status']=='exhausted':
                    barrier=watch.get('delivery_barrier') or {}
                    row=next((r for r in barrier.get('rounds',[]) if r.get('round')==s['round_index']),{})
                    if s['phase'] not in ('windows','review') or row.get('state')!='released':
                        raise ValueError('协作次数已用尽；仅允许恢复已经放行的本轮确认，不会开启新模型任务')
                self._validate(self.state)
            def update(x):
                x.update(status='paused' if action=='pause' else 'active',last_error=None,next_due=0,
                         stage={'network':'delivering','windows':'waiting_windows','review':'waiting_review'}.get(x['phase'],'completed'))
                self._event(x,action,'暂停新数据投递，保留当前复核。' if action=='pause' else '按持久化批次断点恢复；原事件时间及去重记录不变。')
            self._change(ident,update)
            return {'session':self.get(ident)}

    def start(self):
        if self.worker and self.worker.is_alive():return
        self.stop.clear()
        def work():
            while not self.stop.wait(.5):self.tick()
        self.worker=threading.Thread(target=work,name='public-paired-delivery',daemon=True);self.worker.start()

    def close(self):
        self.stop.set()
        if self.worker:self.worker.join(timeout=5)
