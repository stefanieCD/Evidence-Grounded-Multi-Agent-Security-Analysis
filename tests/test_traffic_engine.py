"""Offline fixtures are synthetic unless explicitly loaded from public manifest."""
import hashlib
import io
import json
import socket
import struct
import unittest
from pathlib import Path
from unittest.mock import patch

from agentguard import traffic_engine as engine
from agentguard._vendor import dpkt


def udp(src='192.0.2.10', dst='198.51.100.2', sport=40000, dport=53, data=b'', ipv6=False):
    transport = dpkt.udp.UDP(sport=sport, dport=dport, data=data)
    transport.ulen = len(transport)
    if ipv6:
        ip = dpkt.ip6.IP6(src=socket.inet_pton(socket.AF_INET6, src), dst=socket.inet_pton(socket.AF_INET6, dst), nxt=17, data=transport)
        ip.plen = len(transport)
    else:
        ip = dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(dst), p=17, data=transport)
        ip.len = len(ip)
    return bytes(dpkt.ethernet.Ethernet(src=b'\0'*6, dst=b'\1'*6, type=0x86dd if ipv6 else 0x0800, data=ip))


def tcp(src='192.0.2.10', dst='198.51.100.2', sport=40000, dport=80, data=b''):
    transport = dpkt.tcp.TCP(sport=sport, dport=dport, flags=dpkt.tcp.TH_ACK, data=data)
    ip = dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(dst), p=6, data=transport); ip.len = len(ip)
    return bytes(dpkt.ethernet.Ethernet(src=b'\0'*6, dst=b'\1'*6, type=0x0800, data=ip))


def pcap(packets, link=1):
    file = io.BytesIO(); writer = dpkt.pcap.Writer(file, linktype=link)
    for i, packet in enumerate(packets):
        timestamp, packet = packet if isinstance(packet, tuple) else (1700000000 + i * .1, packet)
        writer.writepkt(packet, ts=timestamp)
    return file.getvalue()


def jsonl(rows):
    return ('\n'.join(json.dumps(row) for row in rows) + '\n').encode()


def conn(uid='a', **kw):
    return {'ts':1700000000, 'uid':uid, 'id.orig_h':'192.0.2.10', 'id.orig_p':40000,
            'id.resp_h':'198.51.100.2', 'id.resp_p':443, 'proto':'tcp',
            'orig_pkts':3, 'resp_pkts':2, 'orig_bytes':300, 'resp_bytes':200, **kw}


def eve(kind='flow', fid=1, **kw):
    return {'timestamp':'2023-11-14T22:13:20.000000Z', 'flow_id':fid,
            'src_ip':'192.0.2.10', 'src_port':40000, 'dest_ip':'198.51.100.2', 'dest_port':443,
            'proto':'TCP', 'event_type':kind, **kw}


class TrafficEngineTests(unittest.TestCase):
    def test_suricata_numeric_timezone_offsets_on_python39(self):
        row=eve('flow', timestamp='2018-07-05T15:51:54.001329-0400',
                flow={'start':'2018-07-05T15:51:53.001329-0400','end':'2018-07-05T15:51:54.001329-0400',
                      'pkts_toserver':1,'bytes_toserver':110})
        result=engine.analyze(jsonl([row]),'suricata_eve','test.jsonl')
        self.assertEqual(1,result['coverage']['accepted_records'])
        self.assertEqual('2018-07-05T19:51:53.001329Z',result['flows'][0]['start_time'])
        self.assertEqual(110,result['overview']['byte_count'])

    def test_public_capture_known_totals_and_provenance(self):
        expected = {'dpkt-http':(43,3,25091), 'dpkt-nb6-http':(10,1,1699), 'dpkt-dns_icmp':(32,9,3100)}
        for item in engine.sample_catalog()['samples']:
            sample = engine.load_sample(item['id']); raw = sample['raw']
            report = engine.analyze(raw, 'auto', item['filename'])
            self.assertEqual(report['provenance']['input_sha256'], item['sha256'])
            self.assertEqual((report['overview']['packet_count'],report['overview']['flow_count'],report['overview']['byte_count']), expected[item['id']])
            self.assertEqual(report['indicators'], [])
            self.assertEqual(report, engine.analyze(raw, 'auto', item['filename']))
        http = engine.analyze(engine.load_sample('dpkt-http')['raw'])
        self.assertIn('www.ethereal.com', [h for f in http['flows'] for h in f['http_hosts']])
        self.assertIn('pagead2.googlesyndication.com', [h for f in http['flows'] for h in f['dns_names']])

    def test_exact_vendored_files_match_wheel_manifest(self):
        root = Path(__file__).resolve().parents[1]
        manifest = json.loads((root / 'third_party/dpkt/manifest.json').read_text())
        self.assertEqual(manifest['artifact_sha256'], '4da4d111d7bf67575b571f5c678c71bddd2d8a01a3d57d489faf0a92c748fbfd')
        for path, sha in manifest['files'].items():
            self.assertEqual(hashlib.sha256((root / 'agentguard/_vendor' / path).read_bytes()).hexdigest(), sha, path)

    def test_bidirectional_packets_not_double_flows(self):
        one = tcp(data=b'GET /private?secret=yes HTTP/1.1\r\nHost: example.test\r\nAuthorization: Bearer SECRET\r\nCookie: pwd=SECRET\r\n\r\nPRIVATEBODY')
        two = tcp(src='198.51.100.2',dst='192.0.2.10',sport=80,dport=40000,data=b'HTTP/1.1 200 OK\r\n\r\nPRIVATEBODY')
        report = engine.analyze(pcap([one,two]))
        self.assertEqual(len(report['flows']),1); flow = report['flows'][0]
        self.assertEqual((flow['packets_to_server'],flow['packets_to_client']),(1,1))
        self.assertEqual(flow['source_records'],[1,2]); self.assertEqual(flow['http_hosts'],['example.test'])
        self.assertEqual(flow['http_methods'],['GET'])
        for secret in ('SECRET','PRIVATEBODY','/private','Authorization','Cookie'):
            self.assertNotIn(secret,json.dumps(report))

    def test_ipv6_udp_dns(self):
        payload = bytes(dpkt.dns.DNS(id=1,qd=[dpkt.dns.DNS.Q(name='ipv6.example.test')]))
        report = engine.analyze(pcap([udp('2001:db8::1','2001:db8::53',data=payload,ipv6=True)]))
        flow = report['flows'][0]
        self.assertEqual(flow['src_ip'],'2001:db8::1'); self.assertEqual(flow['protocol'],'UDP')
        self.assertEqual(flow['dns_names'],['ipv6.example.test'])

    def test_pcapng_mixed_interfaces_resolution_and_endianness(self):
        packet = udp(dport=123)
        # Two sections and mixed link interfaces; do not apply first IDB to all.
        sh = bytes(dpkt.pcapng.SectionHeaderBlockLE())
        id0 = bytes(dpkt.pcapng.InterfaceDescriptionBlockLE(linktype=1))
        opt = dpkt.pcapng.PcapngOptionLE(code=9, data=b'\x03')
        id1 = bytes(dpkt.pcapng.InterfaceDescriptionBlockLE(linktype=101,opts=[opt,dpkt.pcapng.PcapngOptionLE(code=0)]))
        ep0 = bytes(dpkt.pcapng.EnhancedPacketBlockLE(iface_id=0, ts_high=0,ts_low=1000000,pkt_data=packet))
        ep1 = bytes(dpkt.pcapng.EnhancedPacketBlockLE(iface_id=1, ts_high=0,ts_low=2000,pkt_data=packet[14:]))
        big = bytes(dpkt.pcapng.SectionHeaderBlock())+bytes(dpkt.pcapng.InterfaceDescriptionBlock(linktype=1))+bytes(dpkt.pcapng.EnhancedPacketBlock(ts_low=3000000,pkt_data=packet))
        report = engine.analyze(sh+id0+id1+ep0+ep1+big)
        self.assertEqual(report['overview']['packet_count'],3)
        self.assertEqual(report['overview']['first_time'],'1970-01-01T00:00:01.000000Z')
        self.assertEqual(report['overview']['last_time'],'1970-01-01T00:00:03.000000Z')
        self.assertEqual(report['coverage']['malformed_records'],0)

    def test_pcap_truncation_explicit_preserves_good_packets(self):
        raw = pcap([udp(dport=123),udp(dport=123)])[:-3]
        report = engine.analyze(raw)
        self.assertEqual(report['overview']['packet_count'],1)
        self.assertTrue(report['coverage']['truncated'])
        self.assertEqual(report['coverage']['malformed_records'],1)
        self.assertEqual(report['coverage']['input_records'],2)

    def test_pcapng_truncation_and_unknown_interface(self):
        file = io.BytesIO(); writer = dpkt.pcapng.Writer(file)
        writer.writepkt(udp(dport=123), ts=1700000000)
        raw = file.getvalue()
        report = engine.analyze(raw[:-3])
        self.assertTrue(report['coverage']['truncated']); self.assertEqual(report['overview']['packet_count'],0)
        sh = bytes(dpkt.pcapng.SectionHeaderBlockLE())+bytes(dpkt.pcapng.InterfaceDescriptionBlockLE())
        bad = bytes(dpkt.pcapng.EnhancedPacketBlockLE(iface_id=99,ts_low=1,pkt_data=udp()))
        report = engine.analyze(sh+bad)
        self.assertEqual(report['coverage']['malformed_records'],1)
        self.assertEqual(report['overview']['flow_count'],0)

    def test_unknown_linktype_and_nonip_not_malicious(self):
        report = engine.analyze(pcap([b'abc'],link=999))
        self.assertEqual(report['coverage']['skipped_records'],1)
        self.assertEqual(report['indicators'],[])
        self.assertEqual(report['coverage']['issues'][0]['code'],'unsupported_linktype')

    def test_ipv4_fragment_not_decoded_as_whole_stream(self):
        packet = bytearray(udp()); packet[20:22]=b'\x20\x00'
        report = engine.analyze(pcap([bytes(packet)]))
        self.assertEqual(report['overview']['flow_count'],0)
        self.assertEqual(report['coverage']['issues'][0]['code'],'ip_fragment_without_reassembly')

    def test_idle_and_different_uid_not_combined(self):
        packet = udp(dport=123)
        report = engine.analyze(pcap([(1700000000,packet),(1700000400,packet),(1700000401,packet)]))
        self.assertEqual(report['overview']['flow_count'],2)
        report = engine.analyze(jsonl([conn('a'),conn('b')]),'zeek_jsonl')
        self.assertEqual(report['overview']['flow_count'],2)
        self.assertEqual(report['overview']['packet_count'],10)

    def test_zeek_cumulative_counts_application_projection_and_duplicates(self):
        rows = [conn(),conn(orig_pkts=5,orig_bytes=500),
                {k:v for k,v in conn().items() if k not in ('orig_pkts','resp_pkts','orig_bytes','resp_bytes')} | {'server_name':'EXAMPLE.test','subject':'PRIVATE'},
                conn(orig_pkts=5,orig_bytes=500)]
        report = engine.analyze(jsonl(rows),'zeek_jsonl')
        self.assertEqual(report['overview']['packet_count'],7); self.assertEqual(report['overview']['byte_count'],700)
        self.assertEqual(report['coverage']['duplicate_records'],1)
        self.assertEqual(report['flows'][0]['source_records'],[1,2,3])
        self.assertEqual(report['flows'][0]['tls_names'],['example.test'])
        self.assertNotIn('PRIVATE',json.dumps(report))
        self.assertEqual(report['coverage']['unknown_packet_count_records'],1)

    def test_eve_cumulative_snapshots_out_of_order_and_alert(self):
        rows = [eve(flow={'pkts_toserver':5,'pkts_toclient':4,'bytes_toserver':500,'bytes_toclient':400}),
                eve(flow={'pkts_toserver':3,'pkts_toclient':2,'bytes_toserver':300,'bytes_toclient':200}),
                eve('tls',tls={'sni':'service.example.test','certificate':'PRIVATE'}),
                eve('alert',alert={'signature_id':99,'signature':'Sensor candidate','severity':1,'category':'Policy'})]
        report = engine.analyze(jsonl(rows),'suricata_eve')
        self.assertEqual(report['overview']['packet_count'],9); self.assertEqual(report['overview']['byte_count'],900)
        self.assertEqual(len(report['flows']),1)
        self.assertEqual(report['indicators'][0]['kind'],'external_alert')
        self.assertEqual(report['indicators'][0]['assessment'],'candidate')
        self.assertNotIn('PRIVATE',json.dumps(report))

    def test_metadata_rows_never_invent_packet_counts(self):
        report = engine.analyze(jsonl([eve('http',http={'hostname':'example.test','http_method':'GET','url':'/secret'})]))
        self.assertEqual(report['overview']['packet_count'],0); self.assertEqual(report['overview']['byte_count'],0)
        self.assertEqual(report['coverage']['unknown_packet_count_records'],1)
        self.assertEqual(report['flows'][0]['http_hosts'],['example.test'])
        self.assertNotIn('/secret',json.dumps(report))

    def test_port_fanout_has_explicit_threshold_and_evidence(self):
        report = engine.analyze(jsonl([conn(str(p), **{'id.resp_p':p}) for p in range(20)]),'zeek_jsonl')
        hit = next(x for x in report['indicators'] if x['kind']=='port_fanout')
        self.assertEqual(hit['threshold']['distinct_ports_gte'],20)
        self.assertEqual(hit['facts']['distinct_ports'],20)
        self.assertEqual(len(hit['flow_ids']),20)
        self.assertEqual(hit['assessment'],'candidate')

    def test_bad_fields_are_skipped_and_line_numbers_retained(self):
        good = json.dumps(conn()).encode()
        raw = b'# comment\n{bad}\n'+good+b'\n'+json.dumps(conn('b',ts=float('nan'))).encode()+b'\n'
        report = engine.analyze(raw,'zeek_jsonl')
        self.assertEqual(report['flows'][0]['source_records'],[3])
        self.assertEqual(report['coverage']['malformed_records'],2)
        self.assertEqual(report['coverage']['accepted_records'],1)

    def test_input_limits_and_deterministic_identity(self):
        with self.assertRaises(engine.TrafficError): engine.analyze(b'')
        with self.assertRaises(engine.TrafficError): engine.analyze(b'x'*(engine.MAX_INPUT_BYTES+1))
        with self.assertRaises(engine.TrafficError): engine.analyze(b'abc','pcap')
        raw=pcap([udp(dport=123),udp(dport=123)])
        with patch.object(engine,'MAX_PACKETS',1):
            report=engine.analyze(raw)
        self.assertTrue(report['coverage']['truncated']); self.assertEqual(report['overview']['packet_count'],1)
        with patch.object(engine,'MAX_FLOWS',1):
            report=engine.analyze(jsonl([conn('a'),conn('b')]),'zeek_jsonl')
        self.assertTrue(report['coverage']['truncated']); self.assertEqual(len(report['flows']),1)
        with patch.object(engine,'MAX_TEXT_ROWS',1):
            report=engine.analyze(jsonl([conn('a'),conn('b')]),'zeek_jsonl')
        self.assertTrue(report['coverage']['truncated'])
        one=engine.analyze(raw);two=engine.analyze(raw+b'broken')
        self.assertNotEqual(one['flows'][0]['id'],two['flows'][0]['id'])

    def test_invalid_public_id_never_traverses(self):
        with self.assertRaises(engine.TrafficError): engine.load_sample('../../settings.json')

    def test_sni_extracts_hostname_only(self):
        host=b'example.test'; name=b'\0'+struct.pack('!H',len(host))+host
        sni=struct.pack('!H',len(name))+name
        ext=b'\0\0'+struct.pack('!H',len(sni))+sni
        hello=b'\x03\x03'+b'\0'*32+b'\0'+b'\0\x02\x00\x2f'+b'\x01\0'+struct.pack('!H',len(ext))+ext
        handshake=b'\x01'+len(hello).to_bytes(3,'big')+hello
        payload=b'\x16\x03\x03'+struct.pack('!H',len(handshake))+handshake
        report=engine.analyze(pcap([tcp(dport=443,data=payload)]))
        self.assertEqual(report['flows'][0]['tls_names'],['example.test'])
        self.assertEqual(report['flows'][0]['applications'],['TLS'])


if __name__=='__main__': unittest.main()
