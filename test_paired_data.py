"""Public independent sensor provenance, genuine matching and no silent rebasing."""
import copy
import gzip
import hashlib
import json
import unittest
from unittest.mock import patch
from agentguard import paired_data
from agentguard.windows_events import xml_events


class PairedPublicDataTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.catalog = paired_data.catalog()
        cls.loaded = {r['id']: paired_data.load_dataset(r['id']) for r in cls.catalog['datasets']}

    def test_declared_independent_sources_and_bounded_samples(self):
        self.assertEqual({'botsv1-wscript-tcp','botsv1-explorer-tcp'}, set(self.loaded))
        for row in self.catalog['datasets']:
            self.assertEqual('CC0-1.0', row['license'])
            self.assertTrue(row['paired_capture'])
            self.assertEqual(row, self.loaded[row['id']]['metadata'])
            self.assertEqual('splunk_stream_jsonl', row['traffic_format'])
            self.assertFalse(row['provenance']['timestamp_modified'])
            self.assertFalse(row['provenance']['endpoint_modified'])
            self.assertIn('Splunk Stream', row['provenance']['independent_sensor'])
            self.assertLessEqual(row['counts']['windows'],300)
            self.assertLessEqual(row['counts']['traffic'],300)

    def test_windows_exactly_normalize_original_xml_and_traffic_raw_is_verbatim(self):
        for item in self.loaded.values():
            for kind in ('windows','traffic'):
                meta = item['metadata']
                packed = paired_data._read(meta['excerpts'][kind]['resource'])
                for line, record in zip(gzip.decompress(packed).splitlines(), item[kind]):
                    original = json.loads(line)['result']['_raw']
                    origin = record['origin']
                    self.assertEqual(hashlib.sha256(line).hexdigest(), origin['original_record_sha256'])
                    self.assertEqual(hashlib.sha256(original.encode()).hexdigest(), origin['raw_sha256'])
                    self.assertEqual(len(line), origin['source_byte_end']-origin['source_byte_start'])
                    self.assertFalse(origin['timestamp_modified'])
                    if kind == 'windows':
                        event = json.loads(xml_events(original)[0])
                        self.assertEqual(event, record['event'])
                        self.assertEqual(event['TimeCreated'], origin['original_timestamp'])
                    else:
                        self.assertEqual(original, record['raw'])
                        self.assertTrue(origin['independent_of_windows'])
                        self.assertEqual('stream:tcp', origin['sensor'])

    def test_strict_pairs_match_original_tuple_and_original_event_time(self):
        for data in self.loaded.values():
            guids = set()
            for pair in data['pair_validation']:
                w = data['windows'][pair['windows_index']-1]
                t = data['traffic'][pair['traffic_index']-1]
                self.assertLess(paired_data._pair(w,t),4)
                guids.add(w['event']['EventData']['ProcessGuid'])
            self.assertEqual(1,len(guids))
        wscript = self.loaded['botsv1-wscript-tcp']
        self.assertEqual([3.875733,3.173122], [p['original_time_delta_seconds'] for p in wscript['pair_validation']])

    def test_independent_external_connections_and_late_child_really_exist(self):
        d=self.loaded['botsv1-wscript-tcp']; first,second=d['rounds']
        self.assertEqual(2,len(d['rounds']))
        pair1,pair2=d['windows'][2]['event'],d['windows'][3]['event']
        self.assertEqual('37.187.37.150',pair1['EventData']['DestinationIp'])
        self.assertEqual('92.222.104.182',pair2['EventData']['DestinationIp'])
        self.assertEqual(pair1['EventData']['ProcessGuid'],pair2['EventData']['ProcessGuid'])
        child=d['windows'][4]['event']
        self.assertEqual(pair1['EventData']['ProcessGuid'],child['EventData']['ParentProcessGuid'])
        self.assertIn(5,second['windows_indices'])
        self.assertNotIn(5,first['windows_indices'])
        self.assertIn('121214.tmp',child['EventData']['CommandLine'])

    def test_rounds_are_complete_nonduplicated_and_retained_historical_dates(self):
        for d in self.loaded.values():
            for kind in ('windows','traffic'):
                inds=[i for r in d['rounds'] for i in r[kind+'_indices']]
                self.assertEqual(list(range(1,len(d[kind])+1)),sorted(inds))
                self.assertTrue(all(x['origin']['original_timestamp'].startswith('2016-') for x in d[kind]))

    def test_timestamp_and_endpoint_forgery_not_accepted_as_pair(self):
        d=self.loaded['botsv1-wscript-tcp']; w=copy.deepcopy(d['windows'][2]);t=d['traffic'][0]
        w['event']['TimeCreated']='2026-10-23T10:00:00Z'
        with self.assertRaisesRegex(ValueError,'时间差'):paired_data._pair(w,t)
        w=copy.deepcopy(d['windows'][2]);w['event']['EventData']['SourcePort']='65500'
        with self.assertRaisesRegex(ValueError,'五元组'):paired_data._pair(w,t)

    def test_corrupt_excerpt_fails_before_any_model_or_delivery(self):
        read=paired_data._read
        def corrupt(name):
            b=read(name)
            return b[:-1]+bytes([b[-1]^1]) if name.startswith('excerpts/') else b
        with patch.object(paired_data,'_read',side_effect=corrupt):
            with self.assertRaisesRegex(ValueError,'压缩包摘要'):paired_data.load_dataset('botsv1-wscript-tcp')

    def test_corrupt_manifest_and_licenses_fail_closed(self):
        read=paired_data._read
        with patch.object(paired_data,'_read',side_effect=lambda n: read(n)+b' ' if n=='manifest.json' else read(n)):
            with self.assertRaisesRegex(ValueError,'清单摘要'):paired_data.catalog()
        with patch.object(paired_data,'_read',side_effect=lambda n: b'changed' if n.endswith('CC0.txt') else read(n)):
            with self.assertRaisesRegex(ValueError,'许可'):paired_data.catalog()

    def test_original_whole_source_not_falsely_claimed_bundled(self):
        manifest=paired_data._manifest()
        self.assertEqual(664289082,sum(r['compressed_bytes'] for r in manifest['sources'].values()))
        for row in manifest['sources'].values():
            self.assertFalse(row['bundled'])
            self.assertRegex(row['compressed_sha256'],r'^[a-f0-9]{64}$')
            self.assertRegex(row['sha256'],r'^[a-f0-9]{64}$')
        for d in self.loaded.values():
            self.assertTrue(any('完整上游 gzip 未随包' in s for s in d['metadata']['limitations']))

    def test_unknown_dataset_and_path_traversal_rejected(self):
        for value in ('../settings.json','botsv1-wscript-tcp/','missing',None,{}):
            with self.subTest(value=value),self.assertRaises(ValueError):paired_data.load_dataset(value)
        for value in ('/settings.json','../settings.json','..\\settings.json'):
            with self.subTest(value=value),self.assertRaises(ValueError):paired_data._read(value)


if __name__=='__main__':unittest.main()
