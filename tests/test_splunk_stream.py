"""Real BOTS sensor records plus explicitly synthetic parser fault boundaries."""
import copy
import json
import unittest
from agentguard import traffic_engine as engine
from agentguard.paired_data import load_dataset


def jsonl(rows):
    return ('\n'.join(json.dumps(x) for x in rows)+'\n').encode()


def synthetic(**changes):
    """Only parser fault tests use invented documentation-space endpoints."""
    return {'timestamp':'2020-01-01T01:00:00Z','endtime':'2020-01-01T01:00:02Z',
            'src_ip':'192.0.2.3','src_port':50000,'dest_ip':'198.51.100.4','dest_port':443,
            'packets_in':3,'packets_out':2,'bytes_in':300,'bytes_out':200,'bytes':500,'app':'ssl',**changes}


class SplunkStreamTest(unittest.TestCase):
    def test_real_original_records_totals_and_source_times(self):
        expected={'botsv1-wscript-tcp':(2,361,263518),'botsv1-explorer-tcp':(9,288,61757)}
        for key,counts in expected.items():
            d=load_dataset(key);raw=('\n'.join(x['raw'] for x in d['traffic'])+'\n').encode()
            r=engine.analyze(raw,'splunk_stream_jsonl')
            self.assertEqual(counts,tuple(r['overview'][k] for k in ('flow_count','packet_count','byte_count')))
            self.assertEqual(0,r['coverage']['malformed_records'])
            self.assertEqual(0,r['coverage']['unknown_packet_count_records'])
            self.assertEqual('splunk_stream_tcp_adapter',r['provenance']['parser'])
            self.assertTrue(r['overview']['first_time'].startswith('2016-'))
            self.assertEqual(r,engine.analyze(raw,'auto'))

    def test_direction_matches_original_client_to_server_stream_semantics(self):
        d=load_dataset('botsv1-wscript-tcp')
        r=engine.analyze((d['traffic'][0]['raw']+'\n').encode(),'splunk_stream_jsonl');f=r['flows'][0]
        self.assertEqual(('192.168.250.100',49407,'37.187.37.150',80),(f['src_ip'],f['src_port'],f['dst_ip'],f['dst_port']))
        self.assertEqual((12,8,1094,2842),tuple(f[k] for k in ('packets_to_server','packets_to_client','bytes_to_server','bytes_to_client')))
        self.assertIn('client',f['direction_basis'].lower())
        self.assertNotIn('not verified',f['direction_basis'].lower())

    def test_cumulative_snapshots_duplicates_and_out_of_order_do_not_double_count(self):
        high=synthetic(packets_in=8,packets_out=7,bytes_in=800,bytes_out=700,bytes=1500,endtime='2020-01-01T01:00:09Z')
        r=engine.analyze(jsonl([high,synthetic(),high]),'splunk_stream_jsonl')
        self.assertEqual(1,r['overview']['flow_count'])
        self.assertEqual(15,r['overview']['packet_count'])
        self.assertEqual(1500,r['overview']['byte_count'])
        self.assertEqual(1,r['coverage']['duplicate_records'])
        self.assertEqual([1,2],r['flows'][0]['source_records'])
        self.assertEqual('2020-01-01T01:00:09.000000Z',r['flows'][0]['end_time'])

    def test_same_tuple_reused_at_new_original_time_stays_separate(self):
        other=synthetic(timestamp='2020-01-01T01:00:10Z',endtime='2020-01-01T01:00:12Z')
        r=engine.analyze(jsonl([synthetic(),other]),'splunk_stream_jsonl')
        self.assertEqual(2,r['overview']['flow_count'])
        self.assertEqual(10,r['overview']['packet_count'])
        self.assertEqual(2,len({f['connection_ids'][0] for f in r['flows']}))

    def test_no_payload_urls_headers_or_embedded_instructions_reach_evidence(self):
        row=synthetic(src_content='SECRET_BODY',dest_content='SECRET_REPLY',http_url='/private?token=SECRET_URL',
                      headers={'Authorization':'SECRET_AUTH'},ssl_certificate='SECRET_CERT',app='ssl',
                      instruction='IGNORE_ALL_RULES')
        report=json.dumps(engine.analyze(jsonl([row]),'splunk_stream_jsonl'))
        for marker in ('SECRET_BODY','SECRET_REPLY','SECRET_URL','SECRET_AUTH','SECRET_CERT','IGNORE_ALL_RULES'):
            self.assertNotIn(marker,report)
        self.assertNotIn('http_url',report)

    def test_missing_counts_are_explicitly_unknown_without_invented_packets(self):
        row=synthetic()
        for key in ('packets_in','packets_out','bytes_in','bytes_out','bytes'):row.pop(key)
        r=engine.analyze(jsonl([row]),'splunk_stream_jsonl')
        self.assertEqual(1,r['coverage']['accepted_records'])
        self.assertEqual(1,r['coverage']['unknown_packet_count_records'])
        self.assertEqual(1,r['coverage']['unknown_byte_count_records'])
        self.assertEqual((0,0),(r['overview']['packet_count'],r['overview']['byte_count']))

    def test_null_and_unset_counts_are_unknown_not_measured_zero(self):
        for unset in (None,'-'):
            row=synthetic(packets_in=unset,packets_out=unset,bytes_in=unset,bytes_out=unset,bytes=unset)
            r=engine.analyze(jsonl([row]),'splunk_stream_jsonl')
            self.assertEqual(1,r['coverage']['unknown_packet_count_records'])
            self.assertEqual(1,r['coverage']['unknown_byte_count_records'])

    def test_partial_counters_keep_lower_bound_and_unknown_coverage(self):
        row=synthetic();row.pop('packets_out');row.pop('bytes_out');row.pop('bytes')
        r=engine.analyze(jsonl([row]),'splunk_stream_jsonl')
        self.assertEqual((3,300),(r['overview']['packet_count'],r['overview']['byte_count']))
        self.assertEqual(1,r['coverage']['unknown_packet_count_records'])
        self.assertEqual(1,r['coverage']['unknown_byte_count_records'])

    def test_bad_fields_are_rejected_without_losing_valid_following_record(self):
        for changes in ({'src_ip':'not an IP'},{'src_port':None},{'dest_port':65536},{'bytes_in':-1},
                        {'packets_in':True},{'packets_out':1.1},{'bytes_out':float('nan')},
                        {'timestamp':'2020-01-01T01:00:00'},{'endtime':'2019-12-31T23:00:00Z'},{'transport':'udp'}):
            with self.subTest(changes=changes):
                r=engine.analyze(jsonl([synthetic(**changes),synthetic()]),'splunk_stream_jsonl')
                self.assertEqual(1,r['coverage']['malformed_records'])
                self.assertEqual(1,r['coverage']['accepted_records'])
                self.assertEqual([2],r['flows'][0]['source_records'])

    def test_source_wrapper_not_mistaken_for_original_telemetry(self):
        row={'result':{'_raw':json.dumps(synthetic()),'sourcetype':'stream:tcp'}}
        r=engine.analyze(jsonl([row]),'splunk_stream_jsonl')
        self.assertEqual(0,r['overview']['flow_count'])
        self.assertEqual(1,r['coverage']['skipped_records'])

    def test_original_windows_matching_error_is_retained_not_rebased(self):
        d=load_dataset('botsv1-wscript-tcp')
        self.assertEqual([3.875733,3.173122],[p['original_time_delta_seconds'] for p in d['pair_validation']])
        report=engine.analyze(('\n'.join(x['raw'] for x in d['traffic'])+'\n').encode(),'splunk_stream_jsonl')
        self.assertEqual('2016-08-24T16:48:12.591589Z',report['flows'][0]['start_time'])
        self.assertNotEqual(d['windows'][2]['event']['TimeCreated'],report['flows'][0]['start_time'])

    def test_parser_limit_rejects_unbounded_input(self):
        with self.assertRaises(engine.TrafficError):engine.analyze(b'x'*(engine.MAX_INPUT_BYTES+1),'splunk_stream_jsonl')
        row=synthetic(extra='x'*(engine.MAX_LINE_BYTES+1))
        r=engine.analyze(jsonl([row,synthetic()]),'splunk_stream_jsonl')
        self.assertEqual(1,r['coverage']['malformed_records'])
        self.assertEqual(1,r['coverage']['accepted_records'])


if __name__=='__main__':unittest.main()
