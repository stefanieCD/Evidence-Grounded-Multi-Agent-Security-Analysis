"""Windows deployment resource tests and portable PowerShell logic checks.

The portable checks do not install a task, change a Windows certificate store,
read Windows channels or exercise DPAPI. Native-host validation stays separate.
"""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

BASE = Path(__file__).resolve().parents[1] / 'agentguard' / 'collectors'
PWSH = shutil.which('pwsh') or shutil.which('powershell')
NAMES = ('windows.ps1', 'windows-common.ps1', 'windows-install.ps1', 'windows-run.ps1',
         'windows-check.ps1', 'windows-uninstall.ps1', 'windows-sysmon-setup.ps1')


class DeploymentResourceTests(unittest.TestCase):
    def test_all_deployment_resources_declare_ps51(self):
        for name in NAMES:
            self.assertTrue((BASE / name).read_text().startswith('#requires -Version 5.1'), name)

    def test_installer_preserves_security_boundaries(self):
        source = (BASE / 'windows-install.ps1').read_text()
        self.assertIn('Assert-WindowsAdministrator', source)
        self.assertIn('Get-ChannelPreflight', source)
        self.assertIn('-AsSecureString', source)
        self.assertIn('DataProtectionScope]::LocalMachine', source)
        self.assertIn('Protect-DeploymentDirectory', source)
        self.assertIn("-UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest", source)
        self.assertIn('-AtStartup', source)
        self.assertIn('-MultipleInstances IgnoreNew', source)
        arguments = next(line for line in source.splitlines() if line.strip().startswith('$arguments ='))
        self.assertNotRegex(arguments, r'(?i)token|password|Bearer')
        self.assertLess(source.index('Get-ChannelPreflight'), source.index('Register-ScheduledTask'))

    def test_explicit_leaf_trust_does_not_disable_tls(self):
        common = (BASE / 'windows-common.ps1').read_text()
        self.assertIn('CertificateAuthority', common)
        self.assertIn('server_certificate_sha256', common)
        self.assertIn('Test-CertificateHostname', common)
        self.assertIn('NotAfter.ToUniversalTime()', common)
        for name in NAMES:
            source = (BASE / name).read_text()
            self.assertNotRegex(source, r'(?i)SkipCertificateCheck|ServerCertificateValidationCallback|TrustAllCerts|accepteula')
            self.assertNotRegex(source, r'(?im)^\s*(?:Set-WinEvent|Clear-EventLog|auditpol|wevtutil|sysmon|Invoke-Expression|iex)(?:\s|$)')

    def test_credential_and_status_have_separate_storage(self):
        run = (BASE / 'windows-run.ps1').read_text()
        self.assertIn("TokenFile=(Join-Path $directory 'token.dpapi')", run)
        self.assertIn("StatusPath=(Join-Path $directory 'status.json')", run)
        self.assertIn('Assert-ProtectedDeployment', run)
        collector = (BASE / 'windows.ps1').read_text()
        self.assertIn('DataProtectionScope]::LocalMachine', collector)
        health = collector.split('function Get-CollectorHealth', 1)[1].split('function Publish-CollectorHealth', 1)[0]
        self.assertNotRegex(health, r'(?i)token|EventData|Authorization|body_json\s*=')

    def test_optional_sysmon_setup_is_explicit_and_preserves_existing_installations(self):
        import xml.etree.ElementTree as ET
        source = (BASE / 'windows-sysmon-setup.ps1').read_text()
        self.assertIn('Get-AuthenticodeSignature', source)
        self.assertIn("$signature.Status -ne 'Valid'", source)
        self.assertIn('Microsoft Corporation', source)
        self.assertIn('Existing Sysmon installation or channel detected', source)
        self.assertIn('& $SysmonPath -i $ConfigPath', source)
        self.assertNotIn('-accepteula', source.lower())
        self.assertNotIn('Invoke-WebRequest', source)
        installer = (BASE / 'windows-install.ps1').read_text()
        self.assertNotIn('windows-sysmon-setup.ps1', installer)
        xml = ET.parse(BASE / 'windows-sysmon-config.xml').getroot()
        self.assertEqual(xml.tag, 'Sysmon')
        self.assertEqual(xml.attrib['schemaversion'], '4.50')
        tags = {node.tag for node in xml.findall('EventFiltering/RuleGroup/*')}
        self.assertEqual(tags, {'ProcessCreate', 'NetworkConnect', 'DnsQuery', 'FileCreate', 'RegistryEvent', 'ProcessAccess', 'CreateRemoteThread'})

    def test_uninstall_only_removes_own_task_and_secret(self):
        source = (BASE / 'windows-uninstall.ps1').read_text()
        self.assertIn("'AgentGuard-' + $config.source_id", source)
        self.assertIn("'token.dpapi'", source)
        self.assertIn('$RemoveTrustedCertificate', source)
        self.assertIn('added_by_install', source)
        self.assertNotIn('Remove-Item', source)
        self.assertNotIn('-Recurse', source)


@unittest.skipUnless(PWSH, 'PowerShell unavailable; native Windows deployment is not validated')
class DeploymentPowerShellTests(unittest.TestCase):
    def run_ps(self, script, fixtures=None):
        with tempfile.TemporaryDirectory() as folder:
            directory = Path(folder)
            if fixtures:
                fixtures(directory)
            path = directory / 'test.ps1'
            path.write_text(script)
            env = dict(os.environ, AGENTGUARD_DEPLOY_SCRIPTS=str(BASE), AGENTGUARD_TEST_DIR=str(directory.resolve()))
            env.pop('AGENTGUARD_INGEST_TOKEN', None)
            result = subprocess.run([PWSH, '-NoProfile', '-NonInteractive', '-File', str(path)], env=env,
                                    capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            return result.stdout

    def collector_prefix(self):
        return r'''
$ErrorActionPreference = 'Stop'
$ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $env:AGENTGUARD_DEPLOY_SCRIPTS 'windows.ps1'), [ref]$null, [ref]$null)
foreach ($definition in $ast.FindAll({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst]},$false)) { Invoke-Expression $definition.Extent.Text }
$Utf8 = New-Object Text.UTF8Encoding($false,$true)
$MaxBodyBytes = 1048576
$script:ChannelHealth = @{Security=@{status='ok';last_read_utc=$null;last_accepted_utc=$null;accepted_events=[long]0;last_record_id=[long]0;last_error=''}}
$script:LastDelivery=$null
$script:HeartbeatAcknowledged=$null
$script:HeartbeatError=''
'''

    def test_all_resources_parse(self):
        output = self.run_ps(r'''
$ErrorActionPreference='Stop'
foreach ($file in Get-ChildItem -LiteralPath $env:AGENTGUARD_DEPLOY_SCRIPTS -Filter '*.ps1') {
 $tokens=$null; $errors=$null
 $null=[Management.Automation.Language.Parser]::ParseFile($file.FullName,[ref]$tokens,[ref]$errors)
 if ($errors.Count) { throw ($file.Name + ': ' + ($errors.Message -join '; ')) }
}
'ALL_PARSED'
''')
        self.assertIn('ALL_PARSED', output)

    def test_configuration_rejects_cross_origin_channels_unknown_fields(self):
        output = self.run_ps(r'''
. (Join-Path $env:AGENTGUARD_DEPLOY_SCRIPTS 'windows-common.ps1')
$path=Join-Path $env:AGENTGUARD_TEST_DIR 'config.json'
$good=@{schema_version=1;source_id='host-1';endpoint='https://192.0.2.1:8766/api/sources/host-1/ingest';heartbeat_endpoint='https://192.0.2.1:8766/api/sources/host-1/heartbeat';channels=@('Security','Microsoft-Windows-Sysmon/Operational');poll_seconds=5;start_position='end'}
Write-DeploymentJson $path $good
$config=Read-DeploymentConfig $path
if ($config.source_id -ne 'host-1') {throw 'Config not read'}
foreach ($field in @('endpoint','heartbeat_endpoint','channels','poll_seconds','source_id','token')) {
 $bad=$good.Clone()
 switch ($field) {
  endpoint {$bad.endpoint='http://192.0.2.1:8766/api/sources/host-1/ingest'}
  heartbeat_endpoint {$bad.heartbeat_endpoint='https://elsewhere.invalid/api/sources/host-1/heartbeat'}
  channels {$bad.channels=@('Security','System')}
  poll_seconds {$bad.poll_seconds=0}
  source_id {$bad.source_id='../escape'}
  token {$bad.token='must-not-be-in-config'}
 }
 Write-DeploymentJson $path $bad
 $rejected=$false; try {$null=Read-DeploymentConfig $path} catch {$rejected=$true}
 if (-not $rejected) {throw ('Invalid field accepted: '+$field)}
}
'CONFIG_OK'
''')
        self.assertIn('CONFIG_OK', output)

    def test_preflight_reports_missing_disabled_and_access_denied(self):
        output = self.run_ps(r'''
. (Join-Path $env:AGENTGUARD_DEPLOY_SCRIPTS 'windows-common.ps1')
function Get-WinEvent {
 param($ListLog,$LogName,$MaxEvents,$ErrorAction)
 if ($ListLog -eq 'Security') { $value=[pscustomobject]@{IsEnabled=$true;RecordCount=0}; $value | Add-Member ScriptMethod Dispose {};return $value }
 if ($ListLog) {$value=[pscustomobject]@{IsEnabled=$false;RecordCount=0};$value | Add-Member ScriptMethod Dispose {};return $value}
 return @()
}
$result=Get-ChannelPreflight @('Security','Microsoft-Windows-Sysmon/Operational')
if ($result.Security.status -ne 'ok' -or $result['Microsoft-Windows-Sysmon/Operational'].status -ne 'disabled') {throw 'Wrong preflight status'}
function Get-WinEvent {throw [UnauthorizedAccessException]::new('synthetic')}
$result=Get-ChannelPreflight @('Security')
if ($result.Security.status -ne 'access_denied') {throw 'Permission failure hidden'}
'PREFLIGHT_OK'
''')
        self.assertIn('PREFLIGHT_OK', output)

    def test_acknowledged_counts_advance_only_after_durable_commit(self):
        script = self.collector_prefix() + r'''
$Endpoint=[Uri]'https://example.invalid/api/sources/demo/ingest'
$StatePath=Join-Path $env:AGENTGUARD_TEST_DIR 'state.json'
$payload='{"batch_id":"stable","events":[{"Channel":"Security","EventRecordID":44,"EventData":{"secret_event_field":"must-never-reach-status"}}],"notices":[]}'
$state=@{bookmarks=@{};round=0;pending=@{body_json=$payload;batch_id='stable';next_bookmarks=@{Security=@{record_id=44;time_key='ticks:44'}};next_round=1}}
function Invoke-RestMethod {return [pscustomobject]@{accepted=$true;duplicate=$true}}
$original=(Get-Command Save-State).ScriptBlock
function Save-State {throw 'synthetic disk error'}
$failed=$false; try {$null=Send-Pending $state 'dummy'} catch {$failed=$true}
if (-not $failed -or $script:ChannelHealth.Security.accepted_events -ne 0 -or $null -eq $state.pending) {throw 'Failed commit advanced telemetry'}
Set-Item Function:Save-State $original
$done=Send-Pending $state 'dummy'
if ($done.telemetry.channels.Security.accepted_events -ne 1 -or $done.bookmarks.Security.record_id -ne 44) {throw 'Receipt stats lost'}
$health=Get-CollectorHealth $done
$text=ConvertTo-Json $health -Depth 12
if ($text.Contains('must-never-reach-status') -or $text.Contains('dummy')) {throw 'Status leaked data'}
'ACK_COUNTS_OK'
'''
        self.assertIn('ACK_COUNTS_OK', self.run_ps(script))

    def test_heartbeat_retry_reuses_persisted_identity_sequence_and_body(self):
        script = self.collector_prefix() + r'''
$StatusPath=Join-Path $env:AGENTGUARD_TEST_DIR 'status.json'
$HeartbeatEndpoint=[Uri]'https://example.invalid/api/sources/demo/heartbeat'
$script:HeartbeatPath=Join-Path $env:AGENTGUARD_TEST_DIR 'heartbeat.json'
$script:Heartbeat=@{collector_id='0123456789abcdef0123456789abcdef';sequence=[long]0;pending=$null}
$state=@{pending=$null}
$script:bodies=New-Object 'Collections.Generic.List[string]'
$script:fail=$true
function Invoke-RestMethod {param($Body) $script:bodies.Add([Text.Encoding]::UTF8.GetString($Body)); if ($script:fail) {throw 'synthetic network error'};return [pscustomobject]@{accepted=$true}}
Publish-CollectorHealth $state 'dummy-not-persisted'
if ($script:Heartbeat.sequence -ne 1 -or $null -eq $script:Heartbeat.pending) {throw 'Failed heartbeat not durable'}
$script:Heartbeat=ConvertTo-Map (ConvertFrom-Json ([IO.File]::ReadAllText($script:HeartbeatPath)))
$script:fail=$false
Publish-CollectorHealth $state 'dummy-not-persisted'
if ($script:bodies.Count -ne 2 -or $script:bodies[0] -ne $script:bodies[1] -or $null -ne $script:Heartbeat.pending) {throw 'Retry changed heartbeat'}
Publish-CollectorHealth $state 'dummy-not-persisted'
$next=ConvertFrom-Json $script:bodies[2]
if ($next.sequence -ne 2 -or $next.collector_id -ne '0123456789abcdef0123456789abcdef') {throw 'Identity or sequence was reset'}
foreach ($file in @($StatusPath,$script:HeartbeatPath)) {if ([IO.File]::ReadAllText($file).Contains('dummy-not-persisted')) {throw 'Credential leaked'}}
'HEARTBEAT_OK'
'''
        self.assertIn('HEARTBEAT_OK', self.run_ps(script))

    @unittest.skipUnless(shutil.which('openssl'), 'OpenSSL required for generated gateway certificate')
    def test_gateway_generated_certificate_accepted_by_deployment_validation(self):
        def fixtures(directory):
            from agentguard.ingest_gateway import prepare_certificate
            cert, _ = prepare_certificate(directory, '192.0.2.1')
            shutil.copyfile(cert, directory / 'gateway.pem')
        script = r'''
. (Join-Path $env:AGENTGUARD_DEPLOY_SCRIPTS 'windows-common.ps1')
$path=Join-Path $env:AGENTGUARD_TEST_DIR 'gateway.pem'
$cert=[Security.Cryptography.X509Certificates.X509Certificate2]::new([IO.File]::ReadAllBytes($path))
$sha=[Security.Cryptography.SHA256]::Create()
try {$fingerprint=[BitConverter]::ToString($sha.ComputeHash($cert.RawData)).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose();$cert.Dispose()}
$config=@{endpoint='https://192.0.2.1:8766/api/sources/abc/ingest';server_certificate_sha256=$fingerprint}
$accepted=Test-LeafCertificate $path $config
$accepted.Dispose()
'GATEWAY_CERT_OK'
'''
        self.assertIn('GATEWAY_CERT_OK', self.run_ps(script, fixtures))

    @unittest.skipUnless(shutil.which('openssl'), 'OpenSSL required for local certificate fixture')
    def test_certificate_must_be_matching_valid_leaf(self):
        def fixtures(directory):
            for name, ca in [('leaf', 'FALSE'), ('ca', 'TRUE')]:
                cfg = directory / (name + '.cnf')
                cfg.write_text('[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=192.0.2.1\n[ext]\nbasicConstraints=critical,CA:' + ca + '\nsubjectAltName=IP:192.0.2.1,DNS:host.example\nextendedKeyUsage=serverAuth\n')
                subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-config',str(cfg),'-keyout',str(directory/(name+'.key')),'-out',str(directory/(name+'.pem'))],check=True,capture_output=True)
        script = r'''
. (Join-Path $env:AGENTGUARD_DEPLOY_SCRIPTS 'windows-common.ps1')
function Get-Fingerprint($Path) {$c=[Security.Cryptography.X509Certificates.X509Certificate2]::new([IO.File]::ReadAllBytes($Path));$sha=[Security.Cryptography.SHA256]::Create();try{return [BitConverter]::ToString($sha.ComputeHash($c.RawData)).Replace('-','').ToLowerInvariant()}finally{$c.Dispose();$sha.Dispose()}}
$path=Join-Path $env:AGENTGUARD_TEST_DIR 'leaf.pem'
$config=@{endpoint='https://192.0.2.1:8766/api/sources/demo/ingest';server_certificate_sha256=(Get-Fingerprint $path)}
$certificate=Test-LeafCertificate $path $config
$certificate.Dispose()
$config.endpoint='https://host.example/api/sources/demo/ingest'
$certificate=Test-LeafCertificate $path $config
$certificate.Dispose()
foreach ($failure in @('hostname','hash','ca')) {
 $bad=$config.Clone();$candidate=$path
 if ($failure -eq 'hostname') {$bad.endpoint='https://wrong.example/api/sources/demo/ingest'}
 if ($failure -eq 'hash') {$bad.server_certificate_sha256='0'*64}
 if ($failure -eq 'ca') {$candidate=Join-Path $env:AGENTGUARD_TEST_DIR 'ca.pem';$bad.server_certificate_sha256=Get-Fingerprint $candidate}
 $rejected=$false;try {$null=Test-LeafCertificate $candidate $bad}catch{$rejected=$true}
 if (-not $rejected) {throw ('Accepted invalid certificate '+$failure)}
}
'CERTIFICATE_OK'
'''
        self.assertIn('CERTIFICATE_OK', self.run_ps(script, fixtures))


if __name__ == '__main__':
    unittest.main()
