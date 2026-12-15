"""Durable, scoped flow/host cases with at-most-once model reservations.

Only an exact Sysmon 3 tuple/time witness can create a case. A user-selected
network label is a scope assertion, never proof of sensor authenticity. Late
logs re-evaluate retained traffic; uncertain charged attempts are never retried.
"""
from copy import deepcopy
import hashlib
import hmac
import json
import re
import threading

from .engine import now
from .security import digest, verify_bundle
from .sources import SourceError
from .traffic_agents import (case_identity, previous_review, validate_joint_context,
                             MAX_FLOWS, MAX_CORRELATIONS, MAX_DELTA_KEYS, ORCHESTRATION, joint_evidence_keys)

ID = re.compile(r'[a-f0-9]{16}\Z')
MAX_WATCHES, MAX_CASES, MAX_KEYS = 8, 32, 4096
COUNTERS = ('scanned_artifacts','matched_records','new_evidence','auto_runs','model_calls',
            'duplicate_evidence','unmatched_artifacts')


def _identifier(value):
    return isinstance(value,str) and bool(ID.fullmatch(value))


class JointCaseManager:
    def __init__(self, app, writer):
        self.app, self.writer = app, writer
        self.path=app.data_dir/'joint-cases.json'
        self.lock=threading.RLock()
        self.tick_lock=threading.Lock()
        self.stop=threading.Event()
        self.worker=None
        self.state={'schema_version':1,'watches':{}}
        self.recovery_notices=[]
        if self.path.exists():
            try:
                if self.path.stat().st_size>8*1024*1024:
                    raise ValueError('联合案件状态超限')
                state=json.loads(self.path.read_text(encoding='utf-8'))
                self._validate_state(state)
                self.state=state
                changed=False
                for watch in state['watches'].values():
                    if watch.get('inflight'):
                        run=app.get_run(watch['inflight']['run_id'])
                        if run and run.get('finished_at') and run.get('status') in ('completed','degraded') and verify_bundle(run)['valid']:
                            self._finish(watch,run)
                        else:
                            watch.update(status='attention',enabled=False,last_error='上次联合复核中断；保留已占用增量与运行标识，不自动重复可能已计费的请求。')
                            self._event(watch,'recovery_attention',watch['last_error'],run_id=watch['inflight']['run_id'])
                        changed=True
                if changed:
                    self._save(state)
            except (ValueError,OSError,KeyError,TypeError,AttributeError):
                self.state={'schema_version':1,'watches':{}}
                self.recovery_notices=['联合案件状态无法校验，自动处理已停止；原状态文件保留，未重建去重凭据。']

    @staticmethod
    def _validate_state(state):
        if not isinstance(state,dict) or set(state)!={'schema_version','watches'} or state['schema_version']!=1 or not isinstance(state['watches'],dict) or len(state['watches'])>MAX_WATCHES:
            raise ValueError('联合案件状态无效')
        for ident,w in state['watches'].items():
            if (not _identifier(ident) or w.get('id')!=ident or w.get('status') not in ('active','processing','paused','attention','exhausted')
                    or type(w.get('enabled')) is not bool or w.get('mode') not in ('api','demo')
                    or not isinstance(w.get('network_scope'),str) or not 1<=len(w['network_scope'])<=80
                    or not isinstance(w.get('windows_source_ids'),list) or not 1<=len(w['windows_source_ids'])<=8
                    or w['windows_source_ids']!=sorted(set(w['windows_source_ids'])) or any(not _identifier(i) for i in w['windows_source_ids'])
                    or bool(w.get('traffic_feed_id'))==bool(w.get('capture_id'))
                    or not _identifier(w.get('traffic_feed_id') or w.get('capture_id'))
                    or type(w.get('max_auto_runs')) is not int or not 1<=w['max_auto_runs']<=20
                    or not isinstance(w.get('cases'),dict) or len(w['cases'])>MAX_CASES
                    or not isinstance(w.get('timeline'),list) or len(w['timeline'])>100
                    or not isinstance(w.get('stats'),dict) or any(type(w['stats'].get(k)) is not int or w['stats'][k]<0 for k in COUNTERS)
                    or not isinstance(w.get('scanned_signatures'),list) or len(w['scanned_signatures'])>128):
                raise ValueError('联合跟踪字段无效')
            identity={k:w.get(k) for k in ('traffic_feed_id','capture_id','windows_source_ids','network_scope')}
            if digest(identity)[:16]!=ident:
                raise ValueError('联合跟踪来源身份不一致')
            request=w.get('request')
            expected={'orchestration':ORCHESTRATION, **{k:w.get(k) for k in
                ('mode','budget_cny','max_calls','max_parallel','deadline_seconds')}}
            if request!=expected:
                raise ValueError('联合跟踪运行限制不一致')
            for key,low,high in (('max_calls',3,12),('max_parallel',1,3),('deadline_seconds',15,180)):
                if type(w.get(key)) is not int or not low<=w[key]<=high:
                    raise ValueError('联合跟踪运行限制无效')
            if (isinstance(w.get('budget_cny'),bool) or not isinstance(w.get('budget_cny'),(int,float))
                    or not 0<=w['budget_cny']<=.5 or w['mode']=='api' and w['budget_cny']<=0):
                raise ValueError('联合跟踪预算限制无效')
            for cid,c in w['cases'].items():
                if (not _identifier(cid) or c.get('id')!=cid or not isinstance(c.get('seen_keys'),list) or len(c['seen_keys'])>MAX_KEYS
                        or any(not isinstance(k,str) or len(k)>100 for k in c['seen_keys'])
                        or not isinstance(c.get('pending'),list) or len(c['pending'])>8
                        or not isinstance(c.get('timeline'),list) or len(c['timeline'])>50
                        or type(c.get('revision')) is not int or not 0<=c['revision']<=20):
                    raise ValueError('联合案件去重状态无效')
                for pending in c['pending']:
                    if not _identifier(pending.get('analysis_id')) or not isinstance(pending.get('keys'),list) or not 1<=len(pending['keys'])<=MAX_DELTA_KEYS:
                        raise ValueError('联合案件待处理状态无效')
            active=w.get('inflight')
            if active is not None and (not isinstance(active,dict) or not _identifier(active.get('run_id')) or active.get('case_id') not in w['cases']
                    or type(active.get('started')) is not bool or not isinstance(active.get('keys'),list) or not active['keys']):
                raise ValueError('联合案件运行占位无效')
            barrier=w.get('delivery_barrier')
            if barrier is not None:
                if (not isinstance(barrier,dict) or set(barrier)!={'session_id','source_id','token_sha256','active_round','rounds'}
                        or not _identifier(barrier['session_id']) or not _identifier(barrier['source_id'])
                        or barrier['source_id'] not in w['windows_source_ids'] or len(w['windows_source_ids'])!=1
                        or not isinstance(barrier['token_sha256'],str) or not re.fullmatch('[a-f0-9]{64}',barrier['token_sha256'])
                        or not isinstance(barrier['rounds'],dict) or not 1<=len(barrier['rounds'])<=6
                        or (barrier['active_round'] is not None and
                            (type(barrier['active_round']) is not int or not 0<=barrier['active_round']<=5))
                        or set(barrier['rounds'])!={str(i) for i in range(len(barrier['rounds']))}):
                    raise ValueError('配对投递屏障无效')
                active_rounds=[]
                for number,row in barrier['rounds'].items():
                    if (not isinstance(row,dict) or row.get('round')!=int(number) or row.get('state') not in ('active','released')
                            or any(type(row.get(k)) is not int or row[k]<0 for k in ('baseline_runs','new_evidence','pending_revisions'))
                            or not isinstance(row.get('started_at'),str)):
                        raise ValueError('配对投递轮次无效')
                    if row['state']=='active':
                        active_rounds.append(int(number))
                        if row.get('receipt_analysis_id') is not None or row.get('receipt_body_sha256') is not None:
                            raise ValueError('未放行轮次包含接收证明')
                    elif (not _identifier(row.get('receipt_analysis_id')) or not isinstance(row.get('receipt_body_sha256'),str)
                            or not re.fullmatch('[a-f0-9]{64}',row['receipt_body_sha256']) or not isinstance(row.get('released_at'),str)):
                        raise ValueError('配对投递放行凭据无效')
                expected=[barrier['active_round']] if barrier['active_round'] is not None else []
                if active_rounds!=expected or active_rounds and active_rounds[0]!=len(barrier['rounds'])-1:
                    raise ValueError('配对投递屏障与轮次不一致')

    def _save(self,state):
        if len(json.dumps(state,ensure_ascii=False).encode('utf-8'))>8*1024*1024:
            raise SourceError('联合案件状态达到8MiB限额；保留原去重状态，停止新增提交',507)
        self.writer(self.path,state)
        self.state=state

    @staticmethod
    def _event(watch,kind,message,case=None,**extra):
        watch['updated_at']=now()
        event={'timestamp':watch['updated_at'],'kind':kind,'message':message,**extra}
        if case is not None:
            event['case_id']=case['id']
            case['timeline']=(case.get('timeline',[])+[deepcopy(event)])[-50:]
        watch['timeline']=(watch.get('timeline',[])+[event])[-100:]

    @staticmethod
    def _public(w):
        value=deepcopy(w)
        value.pop('scanned_signatures',None)
        value.pop('scan_signature',None)
        value.pop('request',None)
        value['cases']=list(value['cases'].values())
        for c in value['cases']:
            c['pending_revisions']=len(c.pop('pending',[]))
            c['dedup_keys']=len(c.pop('seen_keys',[]))
        active=value.pop('inflight',None)
        value['active_run_id']=active['run_id'] if active and active['started'] else None
        value['reserved_run_id']=active['run_id'] if active else None
        barrier=value.pop('delivery_barrier',None)
        if barrier is not None:
            value['delivery_barrier']={'session_id':barrier['session_id'],'active_round':barrier['active_round'],
                'rounds':deepcopy(list(barrier['rounds'].values()))}
        return value

    def _delivery_owner(self,watch,session_id,round_key,source_token):
        """Private caller capability: source token plus fixed paired source/path.

        HTTP controls never accept this token or invoke these methods. A public
        resume can change enabled state but cannot remove a delivery barrier.
        """
        if not _identifier(session_id) or type(round_key) is not int or not 0<=round_key<=5:
            raise SourceError('配对投递身份或轮次无效')
        if not isinstance(source_token,str) or not 20<=len(source_token)<=200 or len(watch['windows_source_ids'])!=1:
            raise SourceError('配对投递能力凭据无效',403)
        source_id=watch['windows_source_ids'][0]
        with self.app.sources.lock:
            source=deepcopy(self.app.sources.states.get(source_id,{}))
            if not self.app.sources.authenticate(source_id,source_token):
                raise SourceError('配对投递能力凭据不匹配',403)
        metadata=source.get('public_dataset')
        with self.app.traffic.lock:
            feed=deepcopy(self.app.traffic.feeds.get(watch['traffic_feed_id'],{}))
        root=self.app.data_dir.resolve()
        expected=root.parent/(root.name+'-paired-inputs')/session_id/'network.jsonl'
        if (source.get('input_kind')!='public_replay' or not isinstance(metadata,dict) or not metadata.get('paired_capture')
                or feed.get('public_dataset')!=metadata or feed.get('path')!=str(expected)
                or watch['network_scope']!='public-paired:'+metadata['id']):
            raise SourceError('配对投递来源、会话目录或网络范围不匹配',409)
        token_hash=hashlib.sha256(source_token.encode()).hexdigest()
        barrier=watch.get('delivery_barrier')
        if barrier is not None and (barrier['session_id']!=session_id or barrier['source_id']!=source_id
                or not hmac.compare_digest(barrier['token_sha256'],token_hash)):
            raise SourceError('已有配对投递屏障属于其他会话',409)
        return source,token_hash

    @staticmethod
    def _delivery_result(watch,round_key):
        row=deepcopy(watch['delivery_barrier']['rounds'][str(round_key)])
        row['released']=row['state']=='released'
        return {'watch':JointCaseManager._public(watch),'delivery':row}

    def begin_delivery(self,identifier,session_id,round_key,*,source_token):
        """Durably block scan/dispatch before either half of a paired batch."""
        with self.tick_lock,self.lock:
            if identifier not in self.state['watches']:
                raise SourceError('联合跟踪不存在',404)
            state=deepcopy(self.state);w=state['watches'][identifier]
            source,token_hash=self._delivery_owner(w,session_id,round_key,source_token)
            barrier=w.get('delivery_barrier')
            if barrier and str(round_key) in barrier['rounds']:
                return self._delivery_result(w,round_key)
            if (not w['enabled'] or w['status'] in ('attention','exhausted') or w['inflight']
                    or any(c['pending'] for c in w['cases'].values())):
                raise SourceError('上一轮尚未完整封存或跟踪已停止，不能开始下一轮配对投递',409)
            if (barrier and (barrier['active_round'] is not None or round_key!=len(barrier['rounds']))
                    or not barrier and round_key!=0):
                raise SourceError('配对投递轮次必须顺序开始',409)
            if barrier is None:
                barrier={'session_id':session_id,'source_id':source['id'],'token_sha256':token_hash,
                    'active_round':None,'rounds':{}}
                w['delivery_barrier']=barrier
            barrier['active_round']=round_key
            barrier['rounds'][str(round_key)]={'round':round_key,'state':'active','baseline_runs':w['stats']['auto_runs'],
                'receipt_analysis_id':None,'receipt_body_sha256':None,'new_evidence':0,'pending_revisions':0,
                'started_at':now(),'released_at':None}
            self._event(w,'delivery_barrier_started','已持久保存成对投递屏障；流量可解析，当前轮主机凭据确认前不扫描或调用模型。',
                session_id=session_id,round=round_key)
            self._save(state)
            return self._delivery_result(w,round_key)

    def end_delivery(self,identifier,session_id,round_key,*,source_token):
        """Validate receipt, queue the complete pair, then atomically release."""
        with self.tick_lock:
            with self.lock:
                if identifier not in self.state['watches']:
                    raise SourceError('联合跟踪不存在',404)
                w=deepcopy(self.state['watches'][identifier])
                source,_=self._delivery_owner(w,session_id,round_key,source_token)
                barrier=w.get('delivery_barrier')
                if not barrier or str(round_key) not in barrier['rounds']:
                    raise SourceError('该轮尚未保存配对投递屏障',409)
                if barrier['rounds'][str(round_key)]['state']=='released':
                    return self._delivery_result(w,round_key)
                if barrier['active_round']!=round_key or not w['enabled'] or w['status'] in ('attention','exhausted'):
                    raise SourceError('配对投递屏障或跟踪状态不允许放行',409)
                receipt=source.get('receipts',{}).get('paired-%s-%s'%(session_id,round_key))
                analysis_id=(receipt or {}).get('analysis_id')
                if analysis_id is None and receipt and receipt.get('new_records')==0:
                    analysis_id=source.get('last_analysis_id')
                if not receipt or not _identifier(analysis_id) or not re.fullmatch('[a-f0-9]{64}',str(receipt.get('body_sha256',''))):
                    raise SourceError('当前轮 Windows 接收凭据尚未持久确认，保留配对投递屏障',409)
            # _scan writes its queue while the durable barrier is still active.
            # If release persistence fails, a restart cannot dispatch that queue.
            self._scan(identifier,allow_delivery=True)
            with self.lock:
                state=deepcopy(self.state);w=state['watches'][identifier]
                barrier=w['delivery_barrier']
                if (barrier['active_round']!=round_key or not w['enabled']
                        or w['status'] in ('attention','exhausted')):
                    raise SourceError('配对投递屏障在放行时发生变化',409)
                _,signature=self._snapshot(w)
                if w.get('scan_signature')!=signature:
                    raise SourceError('成对证据在扫描后发生变化，保留屏障等待再次确认',409)
                row=barrier['rounds'][str(round_key)]
                row.update(state='released',receipt_analysis_id=analysis_id,receipt_body_sha256=receipt['body_sha256'],
                    new_evidence=sum(len(set(k for p in c['pending'] for k in p['keys'])-set(c['seen_keys'])) for c in w['cases'].values()),
                    pending_revisions=sum(len(c['pending']) for c in w['cases'].values()),released_at=now())
                barrier['active_round']=None
                self._event(w,'delivery_barrier_released','本轮主机接收凭据已确认，成对证据完成联合扫描；现允许分派新增复核。',
                    session_id=session_id,round=round_key,new_evidence=row['new_evidence'],pending_revisions=row['pending_revisions'],
                    receipt_analysis_id=analysis_id)
                self._save(state)
                return self._delivery_result(w,round_key)

    def list(self):
        with self.lock:
            return {'watches':[self._public(w) for w in self.state['watches'].values()],
                'recovery_notices':deepcopy(self.recovery_notices),
                'limits':{'max_watches':MAX_WATCHES,'max_cases_per_watch':MAX_CASES,'max_auto_runs':20,
                    'max_retained_traffic_artifacts':8,'max_record_keys_per_case':MAX_KEYS,'poll_seconds':2,
                    'note':'仅在绑定网络与日志源中按完整双向五元组和时间匹配。保留最近8份流量材料用于晚到日志；新增证据才调用模型，未知费用中断不自动重试。'}}

    def create(self,payload):
        allowed={'traffic_feed_id','capture_id','windows_source_ids','network_scope','mode','max_auto_runs','budget_cny','max_calls','max_parallel','deadline_seconds'}
        if not isinstance(payload,dict) or set(payload)-allowed:
            raise SourceError('联合案件参数含未知字段')
        feed,capture=payload.get('traffic_feed_id'),payload.get('capture_id')
        feed_info=None
        if bool(feed)==bool(capture) or not _identifier(feed or capture):
            raise SourceError('请选择一个流量文件源或实时采集器')
        if feed:
            feed_info=next((f for f in self.app.traffic.list()['feeds'] if f['id']==feed),None)
            if feed_info is None:
                raise SourceError('流量接入源不存在',404)
        else:
            sessions=[]
            for name in ('traffic_capture','socket_observer'):
                manager=getattr(self.app,name,None)
                if manager is not None:
                    sessions.extend(manager.status().get('sessions',[]))
            if capture not in {s['id'] for s in sessions}:
                raise SourceError('实时流量采集器不存在',404)
        sources=payload.get('windows_source_ids')
        if not isinstance(sources,list) or not 1<=len(sources)<=8 or any(not _identifier(v) for v in sources) or len(set(sources))!=len(sources):
            raise SourceError('须绑定1—8个明确的Windows日志源')
        source_info=[]
        for identifier in sources:
            item=self.app.sources.get(identifier)
            source_info.append(item)
            if item['format']!='windows_event':
                raise SourceError('联合案件仅接受Windows/Sysmon日志来源')
        scope=payload.get('network_scope')
        if not isinstance(scope,str) or not 1<=len(scope.strip())<=80 or any(ord(c)<32 for c in scope):
            raise SourceError('请填写明确的采集网络范围标签')
        paired_metadata=(feed_info or {}).get('public_dataset')
        if paired_metadata is not None:
            if (scope.strip()!='public-paired:'+paired_metadata['id'] or len(source_info)!=1
                    or source_info[0].get('input_kind')!='public_replay'
                    or source_info[0].get('public_dataset')!=paired_metadata):
                raise SourceError('公开配对流量须使用固定场景范围及唯一同版本公开日志源，不能另建旁路关联',409)
        mode=payload.get('mode','demo')
        if mode not in ('demo','api'):
            raise SourceError('联合案件运行模式无效')
        values={key:payload.get(key,default) for key,default in (('max_auto_runs',5),('max_calls',10),('max_parallel',3),('deadline_seconds',120))}
        for key,low,high in (('max_auto_runs',1,20),('max_calls',3,12),('max_parallel',1,3),('deadline_seconds',15,180)):
            if type(values[key]) is not int or not low<=values[key]<=high:
                raise SourceError('联合案件运行限制无效：'+key)
        budget=payload.get('budget_cny',.5 if mode=='api' else 0)
        if isinstance(budget,bool) or not isinstance(budget,(float,int)) or not 0<=budget<=.5 or mode=='api' and budget<=0:
            raise SourceError('API每次复核预算须大于0且不超过0.5元')
        identity={'traffic_feed_id':feed,'capture_id':capture,'windows_source_ids':sorted(sources),'network_scope':scope.strip()}
        identifier=digest(identity)[:16]
        with self.lock:
            if self.recovery_notices:
                raise SourceError(self.recovery_notices[0],409)
            if identifier in self.state['watches']:
                return {'watch':self._public(self.state['watches'][identifier]),'duplicate':True}
            if paired_metadata is not None and any(w.get('traffic_feed_id')==feed for w in self.state['watches'].values()):
                raise SourceError('该公开配对流量已有固定来源跟踪，不能另建绕过投递屏障的跟踪',409)
            if len(self.state['watches'])>=MAX_WATCHES:
                raise SourceError('联合案件跟踪数量已达到8个上限',409)
            w={**identity,**values,'id':identifier,'mode':mode,'budget_cny':budget,'status':'active','enabled':True,
                'created_at':now(),'updated_at':now(),'last_error':None,'cases':{},'inflight':None,'timeline':[],
                'stats':dict.fromkeys(COUNTERS,0),'scan_signature':None,'scanned_signatures':[],
                'request':{'orchestration':ORCHESTRATION,'mode':mode,'budget_cny':budget,
                    **{k:values[k] for k in ('max_calls','max_parallel','deadline_seconds')}}}
            self._event(w,'watch_started','已绑定采集网络和Windows日志源；等待精确关联证据，随后自动补证并复核。')
            state=deepcopy(self.state); state['watches'][identifier]=w
            self._save(state)
            return {'watch':self._public(w),'duplicate':False}

    def control(self,identifier,action):
        if action=='poll':
            self.tick()
            with self.lock:
                if identifier not in self.state['watches']:
                    raise SourceError('联合案件跟踪不存在',404)
                return {'watch':self._public(self.state['watches'][identifier])}
        if action not in ('pause','resume'):
            raise SourceError('联合案件控制操作无效')
        with self.lock:
            if identifier not in self.state['watches']:
                raise SourceError('联合案件跟踪不存在',404)
            state=deepcopy(self.state); w=state['watches'][identifier]
            if action=='resume':
                if w['stats']['auto_runs']>=w['max_auto_runs']:
                    raise SourceError('自动运行次数已用完；请检查封存结果',409)
                if w.get('inflight'):
                    if w['status']!='attention':
                        raise SourceError('上一轮已预留或正在运行，请等待封存后恢复',409)
                    run=self.app.get_run(w['inflight']['run_id'])
                    if run and not run.get('finished_at') and run.get('status')!='interrupted':
                        raise SourceError('上一轮仍在运行，请等待完成',409)
                    # Keys were consumed at reservation. Retiring an uncertain
                    # attempt enables only genuinely new evidence, never retry.
                    w['inflight']=None
                w.update(enabled=True,status='active',last_error=None,scan_signature=None)
            else:
                w.update(enabled=False,status='paused')
            self._event(w,'watch_resumed' if action=='resume' else 'watch_paused',
                '已恢复后续新证据；中断占位不会重发。' if action=='resume' else '已暂停新增联合复核；正在运行的任务继续封存。')
            self._save(state)
            return {'watch':self._public(w)}

    @staticmethod
    def _belongs(w,a):
        source=a.get('source',{})
        return (a.get('feed_id')==w['traffic_feed_id'] if w['traffic_feed_id'] else
                source.get('capture_id')==w['capture_id'] or source.get('socket_observer_id')==w['capture_id'])

    def _snapshot(self,w):
        # Raw identity, not refreshed analysis IDs, prevents self-generated
        # correlation revisions from causing an endless rescan loop.
        originals={}
        for a in self.app.traffic.list()['analyses']:
            if self._belongs(w,a):
                originals.setdefault(a['raw_sha256'],a)
        refs=list(originals.values())[:8]
        sources=[self.app.sources.get(i) for i in w['windows_source_ids']]
        signature=digest({'traffic':sorted(a['raw_sha256'] for a in refs),
            'windows':sorted((s['id'],s.get('last_analysis_id')) for s in sources)})
        return refs,signature

    _group_keys=staticmethod(joint_evidence_keys)

    def _linked_windows_runs(self,rows):
        keys={(r['analysis_id'],r['evidence_id']) for r in rows}
        found=[]
        with self.app.lock:
            runs=list(self.app.runs.values())
        for run in runs:
            if run.get('orchestration')!='windows_multi_agent_v1' or not run.get('finished_at'):
                continue
            case=run.get('windows_case',{})
            source=case.get('source',{}).get('analysis_id')
            if any((source,e.get('content',{}).get('record_id')) in keys for e in case.get('evidence',[])) and verify_bundle(run)['valid']:
                found.append(run['id'])
        return sorted(set(found))[:20]

    def _queue_artifact(self,w,analysis):
        flows={f['id']:f for f in analysis['result']['flows']}
        groups={}
        for row in analysis['correlations']:
            if row.get('source_id') not in w['windows_source_ids'] or row.get('flow_id') not in flows:
                continue
            cid=case_identity(w['network_scope'],row,flows[row['flow_id']])
            groups.setdefault(cid,[]).append(row)
        w['stats']['scanned_artifacts']+=1
        if not groups:
            w['stats']['unmatched_artifacts']+=1
            return
        for cid,all_rows in groups.items():
            all_selected=list({r['id']:r for r in all_rows}.values())
            # Queue bounded evidence pages instead of halting a busy process at
            # its thirteenth Sysmon connection. Every page stays source-bound.
            for offset in range(0,len(all_selected),MAX_CORRELATIONS):
                selected=all_selected[offset:offset+MAX_CORRELATIONS]
                fids=list(dict.fromkeys(r['flow_id'] for r in selected))
                keys=self._group_keys(analysis,[flows[i] for i in fids],selected)
                if len(keys)>MAX_DELTA_KEYS:
                    raise ValueError('单次新增联合证据超过2048项，请缩小采集批次；未截断证据')
                c=w['cases'].get(cid)
                if c is None:
                    if len(w['cases'])>=MAX_CASES:
                        raise ValueError('同一跟踪保留的联合案件已达32个，请归档后另建采集源')
                    c={'id':cid,'host':selected[0]['host'],'process_guid':selected[0]['process_guid'],
                        'status':'pending','revision':0,'latest_run_id':None,'windows_run_ids':[],
                        'flow_count':0,'correlation_count':0,'last_analysis_id':None,'last_delta_count':0,
                        'evidence_sources':[],'seen_keys':[],'pending':[],'timeline':[]}
                    w['cases'][cid]=c
                    self._event(w,'matched','流量与主机事件在绑定网络内精确匹配，已归入同一联合案件。',case=c,
                        host=c['host'],network_scope=w['network_scope'])
                known=set(c['seen_keys'])|{k for p in c['pending'] for k in p['keys']}
                fresh=set(keys)-known
                if not fresh:
                    w['stats']['duplicate_evidence']+=len(keys)
                    continue
                if len(set(c['seen_keys'])|known|set(keys))>MAX_KEYS or len(c['pending'])>=8:
                    raise ValueError('联合案件去重或待处理队列已满；保留凭据，暂停自动调用')
                c['pending'].append({'analysis_id':analysis['id'],'flow_ids':fids,'correlation_ids':[r['id'] for r in selected],'keys':keys})
                c.update(flow_count=len({r['flow_id'] for r in all_selected}),correlation_count=len(all_selected),last_analysis_id=analysis['id'],status='pending')
                c['windows_run_ids']=sorted(set(c['windows_run_ids'])|set(self._linked_windows_runs(selected)))[:20]
                new_sources=[{'traffic_analysis_id':analysis['id'],'raw_sha256':analysis['raw_sha256'],
                    'windows_analysis_id':r['analysis_id'],'record_sha256':r['record_sha256'],'source_id':r['source_id'],
                    'flow_id':r['flow_id'],'packet_or_line_indices':flows[r['flow_id']].get('source_records',[]),
                    'windows_line':r['source_record']['line']} for r in selected]
                source_map={(r['traffic_analysis_id'],r['record_sha256']):r for r in c['evidence_sources']+new_sources}
                c['evidence_sources']=list(source_map.values())[-80:]
                w['stats']['matched_records']+=len(selected)
                w['stats']['new_evidence']+=len(fresh)
                self._event(w,'evidence_added','新流量或晚到日志补充了同案证据，已进入持久化复核队列。',case=c,
                    traffic_analysis_id=analysis['id'],new_evidence=len(fresh),matched_records=len(selected))

    def _scan(self,identifier,*,allow_delivery=False):
        with self.lock:
            w=deepcopy(self.state['watches'][identifier])
        if not w['enabled'] or w['status'] in ('attention','exhausted'):
            return
        if w.get('delivery_barrier',{}).get('active_round') is not None and not allow_delivery:
            return
        refs,signature=self._snapshot(w)
        if signature==w['scan_signature']:
            return
        prepared=[]
        for row in refs:
            artifact=self.app.traffic.refresh_scoped(row['id'],w['windows_source_ids'],w['network_scope'])
            prepared.append(artifact)
        with self.lock:
            state=deepcopy(self.state); w=state['watches'][identifier]
            if not w['enabled']:
                return
            for artifact in prepared:
                key=digest({'raw':artifact['raw_sha256'],'correlations':[(r['record_sha256'],r['flow_id']) for r in artifact['correlations']]})
                if key in w['scanned_signatures']:
                    continue
                self._queue_artifact(w,artifact)
                w['scanned_signatures']=(w['scanned_signatures']+[key])[-128:]
            w['scan_signature']=signature
            self._save(state)

    def _finish(self,w,run):
        active=w['inflight']; c=w['cases'][active['case_id']]
        context=run.get('joint_context',{})
        if (run.get('finished_at') and run.get('status') in ('completed','degraded') and verify_bundle(run)['valid']
                and context.get('watch_id')==w['id'] and context.get('case_id')==c['id']
                and context.get('delta_keys')==active['keys']):
            c.update(latest_run_id=run['id'],status='reviewed')
            w['stats']['model_calls']+=run.get('metrics',{}).get('model_calls',0)
            self._event(w,'review_completed','新增证据分析与交叉复核已封存，保留待核查问题供下一轮补证。',case=c,
                run_id=run['id'],model_calls=run.get('metrics',{}).get('model_calls',0),
                review_status=run.get('collaboration',{}).get('review',{}).get('final_status'),
                previous_review_questions=previous_review(run)['questions'])
            w['inflight']=None
            w['status']='active' if w['enabled'] else 'paused'
            if w['stats']['auto_runs']>=w['max_auto_runs']:
                w.update(status='exhausted',enabled=False)
        else:
            c['status']='attention'
            w.update(status='attention',enabled=False,last_error='联合复核未完整封存；保留去重占位，不重复提交或计费。')
            self._event(w,'recovery_attention',w['last_error'],case=c,run_id=active['run_id'])

    def _settle(self,identifier):
        with self.lock:
            w=self.state['watches'][identifier]
            active=w.get('inflight')
            if not active or w['status']=='attention':
                return
            run=self.app.get_run(active['run_id'])
            if not run or not run.get('finished_at'):
                return
            state=deepcopy(self.state); w=state['watches'][identifier]
            self._finish(w,run)
            self._save(state)

    def _dispatch(self,identifier):
        with self.app.lock:
            if self.app.active>=2:
                return
        with self.lock:
            state=deepcopy(self.state); w=state['watches'][identifier]
            if not w['enabled'] or w['inflight'] or w['status'] in ('attention','exhausted'):
                return
            if w.get('delivery_barrier',{}).get('active_round') is not None:
                return
            if w['stats']['auto_runs']>=w['max_auto_runs']:
                w.update(status='exhausted',enabled=False); self._save(state); return
            chosen=None
            for c in w['cases'].values():
                while c['pending']:
                    pending=c['pending'].pop(0)
                    delta=sorted(set(pending['keys'])-set(c['seen_keys']))
                    if delta:
                        chosen=(c,pending,delta); break
                if chosen:
                    break
            if chosen is None:
                if state!=self.state:
                    self._save(state)
                return
            c,pending,delta=chosen
            previous=self.app.get_run(c['latest_run_id']) if c['latest_run_id'] else None
            if previous is not None and not verify_bundle(previous)['valid']:
                raise ValueError('上一轮联合案件无法通过封存核验，未开启下一轮')
            context={'schema_version':1,'watch_id':identifier,'case_id':c['id'],'network_scope':w['network_scope'],
                'windows_source_ids':w['windows_source_ids'],'flow_ids':pending['flow_ids'],
                'correlation_ids':pending['correlation_ids'],'revision':c['revision']+1,'delta_keys':delta,
                'previous_review':previous_review(previous) if previous else None,'windows_run_ids':c['windows_run_ids']}
            # Validate before reservation; malformed inputs cannot burn budget.
            artifact=self.app.traffic.get(pending['analysis_id'],validate_raw=True)
            validate_joint_context(artifact,context)
            rid=digest({'watch':identifier,'case':c['id'],'delta':delta})[:16]
            w['inflight']={'run_id':rid,'case_id':c['id'],'keys':delta,'started':False,'reserved_at':now()}
            w.update(status='processing',last_error=None)
            w['stats']['auto_runs']+=1
            c['seen_keys']=sorted(set(c['seen_keys'])|set(pending['keys']))
            c.update(revision=context['revision'],status='processing',last_delta_count=len(delta))
            self._event(w,'run_reserved','已保存新证据去重占位，将分派独立Agent并执行交叉复核。',case=c,run_id=rid,new_evidence=len(delta))
            self._save(state)
            request={**w['request'],'traffic_analysis_id':pending['analysis_id'],
                'objective':'联合案件 %s 第 %s 轮：针对新流量或晚到Windows证据并行补证，逐项重新核查上轮问题和五元组、时间、进程关联。'%(c['id'],c['revision'])}
        try:
            from .traffic_agents import start
            result=start(self.app,request,run_id=rid,joint_context=context)
            if result['id']!=rid:
                raise ValueError('联合运行返回与预留标识不一致')
        except Exception as error:
            from .traffic_agents import TrafficBusy
            if isinstance(error,TrafficBusy) and self.app.get_run(rid) is None:
                # Typed admission rejection occurs before a budget reservation
                # or model request. It is safe to release only this reservation.
                with self.lock:
                    state=deepcopy(self.state); w=state['watches'][identifier]
                    c=w['cases'][context['case_id']]
                    c['seen_keys']=sorted(set(c['seen_keys'])-set(delta))
                    c['pending'].insert(0,pending)
                    c['revision']-=1
                    c['status']='pending'
                    w['stats']['auto_runs']-=1
                    w.update(inflight=None,status='active' if w['enabled'] else 'paused',last_error=None)
                    self._event(w,'run_queued','并行运行槽位暂满；本次尚未调用模型或预留费用，证据继续排队。',case=c)
                    self._save(state)
                return
            with self.lock:
                state=deepcopy(self.state); w=state['watches'][identifier]
                w.update(status='attention',enabled=False,last_error=str(error)[:300])
                self._event(w,'recovery_attention','联合任务启动未确认；保留增量占位，不自动重复可能已计费的请求。',run_id=rid,error=w['last_error'])
                self._save(state)
            return
        with self.lock:
            state=deepcopy(self.state); w=state['watches'][identifier]
            w['inflight']['started']=True
            self._event(w,'run_started','已启动真实后台任务：调度、并行分析、按问题重查和交叉复核。',case=w['cases'][c['id']],run_id=rid)
            self._save(state)

    def tick(self):
        if not self.tick_lock.acquire(False):
            return
        try:
            with self.lock:
                identifiers=list(self.state['watches'])
            for identifier in identifiers:
                try:
                    self._settle(identifier)
                    self._scan(identifier)
                    self._dispatch(identifier)
                except (OSError,ValueError,KeyError,TypeError) as error:
                    with self.lock:
                        state=deepcopy(self.state); w=state['watches'][identifier]
                        w.update(status='attention',enabled=False,last_error=str(error)[:300])
                        self._event(w,'recovery_attention','联合证据检查或持久化未完成，已停止自动调用。',error=w['last_error'])
                        self._save(state)
        finally:
            self.tick_lock.release()

    def start(self):
        if self.worker and self.worker.is_alive():
            return
        self.stop.clear()
        def work():
            while not self.stop.wait(2):
                try:
                    self.tick()
                except Exception:
                    # A persistence failure never discards state or authorizes retry.
                    pass
        self.worker=threading.Thread(target=work,daemon=True,name='joint-case-followup')
        self.worker.start()

    def close(self):
        self.stop.set()
        if self.worker:
            self.worker.join(timeout=5)
