"""Windows evidence adapters, host-scoped links and fixed-rule behavior.

All command-line strings below are inert fixtures; no process is executed.
"""
import copy
import json
import unittest
from agentguard.batch import AnalysisRunner, verify_analysis
from agentguard import windows_events as win
from agentguard import detection


def event(eid=1, host='win-a', channel='Microsoft-Windows-Sysmon/Operational', **fields):
    return {'EventID': eid, 'Provider_Name': 'Microsoft-Windows-Sysmon' if channel != 'Security' else 'Microsoft-Windows-Security-Auditing',
            'Channel': channel, 'Computer': host, 'TimeCreated': '2026-10-21T01:00:00.123456789Z',
            'EventRecordID': 10, 'EventData': fields}


def run(events):
    result = AnalysisRunner('windows-tests', {'format': 'windows_event', 'text': '\n'.join(json.dumps(e) for e in events)}).execute()
    if result['status'] != 'completed' or not result['audit']['valid']:
        raise AssertionError(result.get('error', result['limitations']))
    return result


class WindowsEvidenceTests(unittest.TestCase):
    def test_precision_is_preserved_in_source_and_normalized_only_for_analysis(self):
        source = event()
        result = run([source])
        self.assertIn('123456789Z', result['records'][0]['raw'])
        self.assertEqual(result['records'][0]['timestamp'], '2026-10-21T01:00:00.123456Z')
        self.assertTrue(verify_analysis(result)['valid'])

    def test_native_xml_userdata_mapping_and_tamper(self):
        xml = '<Events>\n<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Eventlog"/><EventID>1102</EventID><TimeCreated SystemTime="2026-10-21T01:00:00Z"/><Computer>win-a</Computer><Channel>Security</Channel></System><UserData><LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog"><SubjectUserName>alice</SubjectUserName></LogFileCleared></UserData></Event>\n</Events>'
        normalized, provenance = win.xml_events(xml)
        self.assertEqual(json.loads(normalized)['EventData'], {'SubjectUserName': 'alice'})
        self.assertEqual(provenance['line_map'][0]['start_line'], 2)
        result = AnalysisRunner('xml-test', {'format': 'windows_xml', 'text': xml}).execute()
        self.assertTrue(result['audit']['valid'])
        self.assertEqual(result['detections'][0]['match_count'], 1)
        changed = copy.deepcopy(result)
        changed['provenance']['import_adapter']['original_text'] += ' '
        self.assertFalse(verify_analysis(changed)['valid'])

    def test_xml_rejects_entities_extra_text_and_duplicate_fields(self):
        base = '<Event><System><EventID>1</EventID></System><EventData><Data Name="x">a</Data>{}</EventData></Event>'
        for xml in ('<!DOCTYPE Event [<!ENTITY x SYSTEM "file:///etc/passwd">]>' + base.format(''),
                    base.format('') + 'trailing', base.format('<Data Name="x">b</Data>')):
            with self.assertRaises(ValueError):
                win.xml_events(xml)

    def test_winlogbeat_and_wrong_provider_category_gate(self):
        mapped = win.normalize({'@timestamp': '2026-10-21T01:00:00Z', 'winlog': {'event_id': 1, 'provider_name': 'Microsoft-Windows-Sysmon', 'channel': 'Microsoft-Windows-Sysmon/Operational', 'computer_name': 'win-a', 'record_id': 11, 'event_data': {'Image': 'x'}}})
        self.assertEqual(mapped['category'], 'process_creation')
        source = event(Image='C:\\Windows\\net.exe', CommandLine='net user example /add')
        source['Provider_Name'] = 'Other-Provider'
        result = run([source])
        self.assertEqual(result['records'][0]['category'], '')
        self.assertFalse(result['detections'])

    def test_process_access_observation_and_pid_reuse_are_not_creation(self):
        rows = [event(ProcessGuid='{guid-a}', ProcessId='123', Image='a.exe'),
                event(ProcessGuid='{guid-b}', ProcessId='123', Image='b.exe', ParentProcessGuid='{guid-a}'),
                event(10, SourceProcessGUID='{guid-b}', TargetProcessGUID='{already-running}', SourceImage='b.exe', TargetImage='c.exe'),
                event(10, host='win-b', SourceProcessGUID='{guid-b}', TargetProcessGUID='{already-running}', SourceImage='b.exe', TargetImage='c.exe')]
        graph = run(rows)['entities']
        self.assertEqual(len(graph['processes']), 5)
        self.assertEqual([e['kind'] for e in graph['edges']], ['parent_process', 'process_access', 'process_access'])
        targets = [n for n in graph['processes'] if n['process_guid'] == '{already-running}']
        self.assertTrue(all(not n['creation_observed'] for n in targets))
        self.assertNotEqual(targets[0]['id'], targets[1]['id'])
        self.assertEqual(len({n['id'] for n in graph['processes']}), 5)

    def test_graph_network_file_dns_links_and_zero_guid_rejected(self):
        graph = run([event(3, ProcessGuid='{a}', DestinationIp='192.0.2.1', DestinationPort='443'),
                     event(11, ProcessGuid='{a}', TargetFilename='C:\\evidence.txt'),
                     event(22, ProcessGuid='{a}', QueryName='example.test'),
                     event(ProcessGuid='{00000000-0000-0000-0000-000000000000}')])['entities']
        self.assertEqual(len(graph['processes']), 1)
        self.assertEqual({e['kind'] for e in graph['edges']}, {'network_connection', 'file_event', 'dns_query'})

    def test_resolved_names_never_count_as_sid_correlation(self):
        for sid, expected in [('DOMAIN\\alice', 0), ('S-1-5-21-123-456-789-1001', 1)]:
            result = run([event(4720, channel='Security', TargetSid=sid), event(4732, channel='Security', MemberSid=sid)])
            self.assertEqual(len(result['correlations']), expected)
            self.assertEqual(result['coverage']['correlation']['windows']['account_events_without_valid_sid'], 0 if expected else 2)

    def test_cross_host_and_timewindow_account_links_are_rejected(self):
        sid = 'S-1-5-21-1-2-3-1001'
        first, second = event(4720, channel='Security', TargetSid=sid), event(4732, host='win-b', channel='Security', MemberSid=sid)
        self.assertFalse(run([first, second])['correlations'])
        second['Computer'] = 'win-a'
        second['TimeCreated'] = '2026-10-21T02:00:00Z'
        self.assertFalse(run([first, second])['correlations'])

    def test_windows_login_sequences_missing_identity_and_loopback(self):
        rows = [event(4625, channel='Security', TargetDomainName='LAB', TargetUserName='alice', IpAddress='192.0.2.1') for _ in range(5)]
        success = event(4624, channel='Security', TargetDomainName='LAB', TargetUserName='alice', IpAddress='192.0.2.1')
        result = run(rows + [success])
        self.assertEqual({v['rule_id'] for v in result['correlations']}, {'win_failed_logons', 'win_fail_then_success'})
        for r in rows + [success]:
            r['EventData']['TargetUserName'] = ''
        self.assertFalse(run(rows + [success])['correlations'])
        for r in rows + [success]:
            r['EventData'].update(TargetUserName='alice', IpAddress='::1')
        self.assertFalse(run(rows + [success])['correlations'])

    def test_long_windows_fields_preserved_and_mining_truncation_disclosed(self):
        source = event(Message='')
        source['Message'] = 'x' * 5000
        result = run([source])
        self.assertEqual(result['records'][0]['message'], source['Message'])
        self.assertEqual(result['coverage']['mining']['shortened_view_line_ids'], [1])

    def test_graph_modification_breaks_audit(self):
        result = run([event(ProcessGuid='{a}', Image='a.exe')])
        result['entities']['processes'][0]['image'] = 'forged.exe'
        self.assertFalse(verify_analysis(result)['valid'])


class WindowsSigmaTests(unittest.TestCase):
    def test_six_extensions_match_inert_positive_and_reject_negative(self):
        cases = [
            ('cd219ff3-fa99-45d4-8380-a7d15116c6dc', 1, {'Image': 'C:\\Windows\\net.exe', 'CommandLine': 'net user example /add'}, 'CommandLine', 'net user example'),
            ('ca2092a1-c273-4878-9b4b-0d60115bf5ea', 1, {'Image': 'C:\\Windows\\powershell.exe', 'CommandLine': 'powershell.exe -enc JABexample'}, 'CommandLine', 'powershell.exe -file example.ps1'),
            ('cc36992a-4671-4f21-a91d-6c2b72a2edf5', 1, {'Image': 'C:\\Windows\\wevtutil.exe', 'CommandLine': 'wevtutil cl System'}, 'CommandLine', 'wevtutil enum-logs'),
            ('a642964e-bead-4bed-8910-1bb4d63e3b4d', 1, {'CommandLine': 'mimikatz fixture-only'}, 'CommandLine', 'normal.exe'),
            ('a49fa4d5-11db-418c-8473-1e014a8dd462', 10, {'SourceImage': 'C:\\Windows\\rundll32.exe', 'TargetImage': 'C:\\Windows\\lsass.exe', 'CallTrace': 'C:\\Windows\\comsvcs.dll'}, 'TargetImage', 'C:\\Windows\\notepad.exe'),
            ('974515da-6cc5-4c95-ae65-f97f9150ec7f', 13, {'TargetObject': 'HKLM\\System\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\DomainProfile\\EnableFirewall', 'Details': 'DWORD (0x00000000)'}, 'Details', 'DWORD (0x00000001)')]
        for rule_id, eid, fields, field, negative in cases:
            with self.subTest(rule=rule_id):
                self.assertIn(rule_id, {r['rule_id'] for r in run([event(eid, **fields)])['detections']})
                fields[field] = negative
                self.assertNotIn(rule_id, {r['rule_id'] for r in run([event(eid, **fields)])['detections']})

    def test_original_filename_or_branch_and_required_field_coverage(self):
        result = run([event(OriginalFileName='net.exe', CommandLine='net user example /add')])
        self.assertIn('cd219ff3-fa99-45d4-8380-a7d15116c6dc', {r['rule_id'] for r in result['detections']})
        rule = next(r for r in result['coverage']['rules'] if r['id'] == 'cd219ff3-fa99-45d4-8380-a7d15116c6dc')
        self.assertEqual(rule['required_fields'], ['CommandLine', 'Image', 'OriginalFileName'])

    def test_optional_filter_and_unknown_filter_are_not_false_positives(self):
        rule = next(r for r in detection.rules() if r['id'] == 'ca2092a1-c273-4878-9b4b-0d60115bf5ea')
        self.assertFalse(detection.evaluate(rule, win.normalize(event(Image='C:\\pwsh.exe', CommandLine='pwsh.exe -enc JABexample -ExecutionPolicy remotesigned '))))
        self.assertIsNone(detection.evaluate(rule, win.normalize(event(Image='C:\\pwsh.exe'))))
        clearing = next(r for r in detection.rules() if r['id'] == 'cc36992a-4671-4f21-a91d-6c2b72a2edf5')
        self.assertIsNone(detection.evaluate(clearing, win.normalize(event(Image='C:\\wevtutil.exe', CommandLine='wevtutil sl System'))))
        self.assertFalse(detection.evaluate(clearing, win.normalize(event(Image='C:\\wevtutil.exe', ParentImage='C:\\Windows\\System32\\msiexec.exe', CommandLine='wevtutil sl System'))))

    def test_conditions_have_precedence_and_no_eval(self):
        self.assertTrue(detection._condition('a or b and c', {'a': True, 'b': True, 'c': False}))
        self.assertFalse(detection._condition('(a or b) and c', {'a': True, 'b': True, 'c': False}))
        self.assertIsNone(detection._condition('a and not b', {'a': True, 'b': None}))
        for text in ["__import__('os')", 'a; b', '1 of missing_*', '(a', 'a b']:
            with self.assertRaises(ValueError):
                detection._condition(text, {'a': True, 'b': False})


if __name__ == '__main__':
    unittest.main()
