import io
import json
import os
import socket
import struct
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from agentguard.collectors import CollectorError
from agentguard.security import digest
from agentguard.server import private_write
from agentguard.traffic_capture import TrafficCaptureManager, read_pcap_batch, _pcap_path


def pcap_header(order='<', nano=False):
    magic = (b'\x4d\x3c\xb2\xa1' if nano else b'\xd4\xc3\xb2\xa1') if order=='<' else (b'\xa1\xb2\x3c\x4d' if nano else b'\xa1\xb2\xc3\xd4')
    return magic+struct.pack(order+'HHIIII',2,4,0,0,256,1)


def packet(value=b'packet-one', order='<', seconds=1700000000):
    return struct.pack(order+'IIII',seconds,100,len(value),len(value))+value


class FakeTraffic:
    def __init__(self):
        self.inputs=[]
        self.artifacts={}
        self.fail=False
    def ingest(self, raw, fmt, filename, **kwargs):
        if self.fail:
            raise OSError('injected durable storage failure')
        self.inputs.append((raw,fmt,filename,kwargs))
        identifier=digest({'raw':raw.hex(),'format':fmt,'filename':filename,**kwargs})[:16]
        self.artifacts[identifier]={'id':identifier}
        return self.artifacts[identifier]


class PcapTransactions(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.path=Path(self.temp.name).resolve()/'sensor.pcap'
    def tearDown(self):
        self.temp.cleanup()
    def test_complete_boundary_and_half_packet_are_resumable(self):
        one=packet(); two=packet(b'packet-two',seconds=1700000001)
        self.path.write_bytes(pcap_header()+one+two[:-3])
        first=read_pcap_batch(str(self.path))
        self.assertEqual(first['raw'],pcap_header()+one)
        self.assertEqual(first['cursor']['offset'],24+len(one))
        self.assertEqual(first['pending_bytes'],len(two)-3)
        self.assertEqual(first['records'][0]['packet_index'],1)
        self.path.write_bytes(pcap_header()+one+two)
        second=read_pcap_batch(str(self.path),first['cursor'])
        self.assertEqual(second['raw'],pcap_header()+two)
        self.assertEqual(second['records'][0]['packet_index'],2)
        self.assertEqual(second['records'][0]['byte_start'],24+len(one))
        self.assertEqual(read_pcap_batch(str(self.path),second['cursor'])['records'],[])
    def test_both_endians_and_nanosecond_files(self):
        for order in ('<','>'):
            for nano in (True,False):
                with self.subTest(order=order,nano=nano):
                    self.path.write_bytes(pcap_header(order,nano)+packet(order=order))
                    self.assertEqual(len(read_pcap_batch(str(self.path))['records']),1)
    def test_header_can_arrive_in_pieces(self):
        self.path.write_bytes(pcap_header()[:10])
        first=read_pcap_batch(str(self.path))
        self.assertIsNone(first['cursor'])
        self.assertEqual(first['pending_bytes'],10)
        self.path.write_bytes(pcap_header()+packet())
        self.assertEqual(len(read_pcap_batch(str(self.path),first['cursor'])['records']),1)
    def test_tail_from_end_preserves_partial_packet(self):
        one=packet(); two=packet(b'next')
        self.path.write_bytes(pcap_header()+one+two[:17])
        first=read_pcap_batch(str(self.path),start_position='end')
        self.assertEqual(first['records'],[])
        self.assertEqual(first['skipped_packets'],1)
        self.assertEqual(first['cursor']['offset'],24+len(one))
        self.path.write_bytes(pcap_header()+one+two)
        second=read_pcap_batch(str(self.path),first['cursor'],start_position='end')
        self.assertEqual(second['records'][0]['packet_index'],2)
    def test_rotation_has_new_generation_and_coverage_notice(self):
        self.path.write_bytes(pcap_header()+packet())
        old=read_pcap_batch(str(self.path))
        self.path.rename(self.path.with_suffix('.old'))
        self.path.write_bytes(pcap_header()+packet(b'new-file'))
        new=read_pcap_batch(str(self.path),old['cursor'])
        self.assertEqual(new['cursor']['generation'],1)
        self.assertEqual(new['records'][0]['packet_index'],1)
        self.assertEqual(new['notices'][0]['kind'],'rotation')
    def test_same_inode_rewrite_detected_even_same_length(self):
        self.path.write_bytes(pcap_header()+packet(b'aaaaaaaa'))
        old=read_pcap_batch(str(self.path))
        self.path.write_bytes(pcap_header()+packet(b'bbbbbbbb'))
        new=read_pcap_batch(str(self.path),old['cursor'])
        self.assertEqual(new['notices'][0]['kind'],'rewrite')
        self.assertEqual(new['cursor']['generation'],1)
    def test_invalid_packet_cannot_advance_cursor(self):
        self.path.write_bytes(pcap_header()+struct.pack('<IIII',1,0,257,257)+b'x'*257)
        with self.assertRaisesRegex(ValueError,'包头'):
            read_pcap_batch(str(self.path))
    def test_read_limit_is_packet_aligned(self):
        self.path.write_bytes(pcap_header()+packet(b'a')+packet(b'b'))
        first=read_pcap_batch(str(self.path),max_packets=1)
        second=read_pcap_batch(str(self.path),first['cursor'],max_packets=1)
        self.assertEqual(first['records'][0]['byte_end'],second['records'][0]['byte_start'])
        self.assertEqual(second['records'][0]['packet_index'],2)
    def test_pcapng_and_symlinks_are_not_misparsed(self):
        self.path.write_bytes(b'\x0a\x0d\x0d\x0a'+b'x'*30)
        with self.assertRaisesRegex(ValueError,'经典 PCAP'):
            read_pcap_batch(str(self.path))
        original=self.path.with_suffix('.original')
        self.path.rename(original)
        self.path.symlink_to(original)
        with self.assertRaises(CollectorError):
            read_pcap_batch(str(self.path))
    def test_unsafe_paths_and_cursor_rejected(self):
        for path in ('relative.pcap','//server/capture.pcap','/tmp/../capture.pcap','/tmp/settings.pcap','/tmp/test.pcapng'):
            with self.subTest(path=path),self.assertRaises(ValueError):
                _pcap_path(path)
        self.path.write_bytes(pcap_header())
        with self.assertRaises(ValueError):
            read_pcap_batch(str(self.path),{'offset':24})


class CaptureManagerTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.base=Path(self.temp.name).resolve()
        self.data=self.base/'private';self.data.mkdir()
        self.path=self.base/'sensor.pcap';self.path.write_bytes(pcap_header()+packet())
        self.traffic=FakeTraffic()
        self.app=SimpleNamespace(data_dir=self.data,traffic=self.traffic)
        self.manager=TrafficCaptureManager(self.app,private_write)
    def tearDown(self):
        self.manager.close();self.temp.cleanup()
    def create(self,**kwargs):
        return self.manager.create({'mode':'pcap_tail','path':str(self.path),'start_position':'beginning',**kwargs})
    def test_ingestion_keeps_original_record_offsets_and_does_not_repeat(self):
        session=self.create()
        a=self.manager.poll(session['id']);b=self.manager.poll(session['id'])
        self.assertEqual(a['accepted_packets'],1)
        self.assertEqual(b['accepted_packets'],1)
        self.assertEqual(len(self.traffic.inputs),1)
        source=self.traffic.inputs[0][3]['source']
        self.assertEqual(source['kind'],'continuous_pcap')
        self.assertEqual(source['record_map'][0]['byte_start'],24)
        self.assertEqual(source['record_map'][0]['packet_index'],1)
        self.assertEqual(source['file_identity']['inode'],self.path.stat().st_ino)
    def test_storage_failure_preserves_cursor_then_resume_retries(self):
        session=self.create()
        self.traffic.fail=True
        first=self.manager.poll(session['id'])
        self.assertEqual(first['accepted_packets'],0)
        self.assertIsNone(self.manager.sessions[session['id']]['cursor'])
        self.traffic.fail=False
        second=self.manager.poll(session['id'])
        self.assertEqual(second['accepted_packets'],1)
    def test_restart_does_not_reanalyze_acknowledged_packets(self):
        session=self.create()
        self.manager.poll(session['id'])
        restarted=TrafficCaptureManager(self.app,private_write)
        try:
            result=restarted.poll(session['id'])
            self.assertEqual(result['accepted_packets'],1)
            self.assertEqual(len(self.traffic.inputs),1)
        finally:
            restarted.close()
    def test_crash_between_artifact_and_cursor_commit_reuses_artifact_id(self):
        session=self.create()
        def failed_writer(path,value):
            raise OSError('simulated lost cursor commit')
        self.manager.write=failed_writer
        with self.assertRaises(OSError):self.manager.poll(session['id'])
        self.assertEqual(len(self.traffic.artifacts),1)
        restarted=TrafficCaptureManager(self.app,private_write)
        try:
            result=restarted.poll(session['id'])
            self.assertEqual(result['accepted_packets'],1)
            self.assertEqual(len(self.traffic.inputs),2)
            self.assertEqual(len(self.traffic.artifacts),1)
        finally:restarted.close()
        self.manager.write=private_write
    def test_pause_resume_and_packet_limit(self):
        session=self.create(packet_limit=1)
        self.manager.control(session['id'],'pause')
        self.assertEqual(self.manager.poll(session['id'])['accepted_packets'],0)
        self.manager.control(session['id'],'resume')
        result=self.manager.poll(session['id'])
        self.assertEqual(result['status'],'completed')
        with self.assertRaisesRegex(ValueError,'总量限额'):
            self.manager.control(session['id'],'resume')
    def test_permission_failure_is_visible_without_spawn_or_privilege_changes(self):
        caps={'native':{'available':False,'permission':'denied','reason':'BPF permission denied'}}
        with patch.object(self.manager,'interfaces',return_value=[{'name':'lo0','index':1}]),patch.object(self.manager,'capabilities',return_value=caps),patch('agentguard.traffic_capture._native_executable',return_value='/usr/sbin/tcpdump'),patch('agentguard.traffic_capture.subprocess.Popen') as spawn:
            result=self.manager.create({'mode':'native','interface':'lo0','hosts':['127.0.0.1']})
        self.assertEqual(result['status'],'attention')
        self.assertEqual(result['error_code'],'permission_denied')
        self.assertFalse(Path(result['path']).exists())
        spawn.assert_not_called()
    def test_native_command_uses_fixed_executable_and_structured_filter(self):
        caps={'native':{'available':True,'permission':'available','reason':''}}
        process=Mock();process.stderr=io.BytesIO(b'');process.poll.return_value=0
        with patch.object(self.manager,'interfaces',return_value=[{'name':'lo0','index':1}]),patch.object(self.manager,'capabilities',return_value=caps),patch('agentguard.traffic_capture._native_executable',return_value='/usr/sbin/tcpdump'),patch('agentguard.traffic_capture.subprocess.Popen',return_value=process) as spawn:
            result=self.manager.create({'mode':'native','interface':'lo0','hosts':['127.0.0.1'],'ports':[8765]})
        args,kwargs=spawn.call_args
        self.assertEqual(args[0][0],'/usr/sbin/tcpdump')
        self.assertIn('-p',args[0]);self.assertIn('-c',args[0])
        self.assertEqual(args[0][args[0].index('-G')+1],'120')
        self.assertEqual(args[0][args[0].index('-W')+1],'1')
        self.assertEqual(args[0][-1],'tcp and (host 127.0.0.1) and (port 8765)')
        self.assertFalse(kwargs['shell'])
        self.assertEqual(set(kwargs['env']),{'PATH','LANG','LC_ALL'})
        self.assertEqual(Path(result['path']).stat().st_mode & 0o777,0o600)
    def test_stop_native_capture_drains_complete_packets_without_respawn(self):
        caps={'native':{'available':True,'permission':'available','reason':''}}
        process=Mock();process.stderr=io.BytesIO(b'');process.poll.return_value=0
        with patch.object(self.manager,'interfaces',return_value=[{'name':'lo0','index':1}]),patch.object(self.manager,'capabilities',return_value=caps),patch('agentguard.traffic_capture._native_executable',return_value='/usr/sbin/tcpdump'),patch('agentguard.traffic_capture.subprocess.Popen',return_value=process) as spawn:
            session=self.manager.create({'mode':'native','interface':'lo0','hosts':['127.0.0.1'],'batch_packets':1})
            Path(session['path']).write_bytes(pcap_header()+packet(b'a')+packet(b'b')+packet(b'c'))
            first=self.manager.control(session['id'],'stop')
            self.assertEqual(first['status'],'draining')
            self.assertEqual(first['accepted_packets'],1)
            self.manager.poll(session['id'])
            last=self.manager.poll(session['id'])
            self.assertEqual(last['status'],'stopped')
            self.assertEqual(last['accepted_packets'],3)
            self.assertIsNone(last['error'])
            self.assertEqual(spawn.call_count,1)

    def test_arbitrary_filter_and_unbounded_scope_are_rejected(self):
        with patch.object(self.manager,'interfaces',return_value=[{'name':'lo0','index':1}]):
            for params in ({'filter':'host 1.2.3.4; touch /tmp/x'}, {'hosts':['127.0.0.1;id']},{'ports':[]},{'hosts':[{}]}, {'hosts':['127.0.0.1'],'packet_limit':50000,'byte_limit':1024*1024}):
                with self.subTest(params=params),self.assertRaises(ValueError):
                    self.manager.create({'mode':'native','interface':'lo0',**params})
    def test_corrupt_state_fails_closed_and_is_preserved(self):
        self.create()
        path=self.manager.root/'sessions.json'
        original=path.read_bytes()
        bad=json.loads(original)
        next(iter(bad.values()))['cursor']={'offset':24}
        private_write(path,bad);saved=path.read_bytes()
        restarted=TrafficCaptureManager(self.app,private_write)
        self.assertTrue(restarted.recovery_notices)
        self.assertEqual(path.read_bytes(),saved)
        self.assertEqual(restarted.status()['sessions'],[])
    def test_external_capture_cannot_read_private_data_or_claim_filter(self):
        target=self.data/'hidden.pcap';target.write_bytes(pcap_header()+packet())
        with self.assertRaises(ValueError):self.manager.create({'mode':'pcap_tail','path':str(target)})
        with self.assertRaises(ValueError):self.create(hosts=['127.0.0.1'])


if __name__=='__main__':unittest.main()
