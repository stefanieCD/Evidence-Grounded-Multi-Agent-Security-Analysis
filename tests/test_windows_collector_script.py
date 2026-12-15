"""Packaging/guardrail checks and optional PowerShell parser + mocked tests.

These tests never read Windows channels, send HTTP, or retrieve a token. Without
pwsh/powershell, runtime checks are explicitly skipped, not counted as evidence
of a successful Windows deployment.
"""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "agentguard" / "collectors" / "windows.ps1"
PWSH = shutil.which("pwsh") or shutil.which("powershell")


class WindowsCollectorResourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = SCRIPT.read_text(encoding="utf-8")

    def test_resource_declares_supported_runtime_and_unvalidated_scope(self):
        self.assertTrue(self.source.startswith("#requires -Version 5.1"))
        self.assertIn("not been validated against a live Windows host", self.source)
        self.assertIn("$StartPosition = 'end'", self.source)
        self.assertIn("[switch]$Once", self.source)

    def test_transport_guardrails_and_exclusive_endpoint_are_present(self):
        self.assertIn("[Net.IPAddress]::IsLoopback($address)", self.source)
        self.assertIn("$Value.Scheme -eq 'https'", self.source)
        self.assertIn("$Value.UserInfo -or $Value.Query -or $Value.Fragment", self.source)
        self.assertEqual(len(re.findall(r"\bInvoke-RestMethod\b", self.source)), 2)
        self.assertIn("-Uri $Endpoint.AbsoluteUri", self.source)
        self.assertIn("-MaximumRedirection 0 -TimeoutSec 30", self.source)
        self.assertNotRegex(self.source, r"(?i)SkipCertificateCheck|ServerCertificateValidationCallback|TrustAllCerts")

    def test_token_is_only_prompted_or_read_from_named_environment(self):
        self.assertIn("GetEnvironmentVariable('AGENTGUARD_INGEST_TOKEN', 'Process')", self.source)
        self.assertIn("-AsSecureString", self.source)
        self.assertIn("ZeroFreeBSTR", self.source)
        save = self.source.split("function Save-State", 1)[1].split("function New-Notice", 1)[0]
        self.assertNotRegex(save, r"(?i)\$token|\$BearerToken|Authorization")
        for statement in re.findall(r"(?m)^\s*(?:Write-Host|Write-Warning|Write-Output).*$", self.source):
            self.assertNotRegex(statement, r"(?i)\$token|\$BearerToken|Authorization|Exception\.Message")

    def test_fixed_limits_and_no_event_commands_or_policy_changes(self):
        self.assertIn("$MaxBodyBytes = 1048576", self.source)
        self.assertIn("Get-Events $Channel $xpath 200 $true", self.source)
        self.assertIn("$events.Count -gt 500", self.source)
        self.assertIn("event_too_large", self.source)
        self.assertNotRegex(self.source, r"(?im)^\s*(?:Invoke-Expression|iex|Start-Process|Invoke-Command|Set-WinEvent|Clear-EventLog|wevtutil|auditpol|sysmon)(?:\s|$)")

    def test_pending_is_saved_before_delivery_and_bookmarks_after_ack(self):
        entry = self.source.split("# Entry point is isolated", 1)[1]
        self.assertLess(entry.index("Save-State $state"), entry.index("$state = Send-Pending $state $token"))
        sender = self.source.split("function Send-Pending", 1)[1].split("# Entry point is isolated", 1)[0]
        self.assertLess(sender.index("$response.accepted"), sender.index("$committed.bookmarks = $pending.next_bookmarks"))
        self.assertLess(sender.index("Save-State $committed"), sender.index("return $committed"))
        self.assertIn("$pending.body_json", sender)
        self.assertIn("[IO.File]::Replace", self.source)
        self.assertIn("$stream.Flush($true)", self.source)
        self.assertIn("[IO.FileShare]::None", entry)

    def test_clear_retention_errors_and_event_identity_are_explicit(self):
        for code in ("record_id_reset", "record_id_reused", "bookmark_expired", "retention_gap",
                     "channel_changed", "channel_not_installed", "channel_access_denied", "channel_disabled"):
            self.assertIn(code, self.source)
        self.assertIn("$Record.TimeCreated.ToUniversalTime().Ticks", self.source)
        self.assertIn("ss.fffffff'Z'", self.source)
        for field in ("EventID", "Provider_Name", "Channel", "Computer", "TimeCreated", "EventRecordID", "EventData"):
            self.assertRegex(self.source, r"(?m)^\s+" + field + r" = ")
        self.assertIn("ambiguous_event_fields", self.source)
        self.assertIn("[Xml.DtdProcessing]::Prohibit", self.source)

    def test_no_ambiguous_interpolated_channel_scope_syntax(self):
        self.assertNotRegex(self.source, r"\$Channel:")
        self.assertIn("${Channel}:", self.source)


@unittest.skipUnless(PWSH, "PowerShell not installed: no PS syntax/runtime or Windows-host validation claimed")
class WindowsCollectorPowerShellTests(unittest.TestCase):
    def run_powershell(self, body):
        with tempfile.TemporaryDirectory() as directory:
            harness = Path(directory) / "check.ps1"
            harness.write_text(body, encoding="utf-8")
            env = dict(os.environ)
            env.pop("AGENTGUARD_INGEST_TOKEN", None)
            env["AGENTGUARD_SCRIPT_UNDER_TEST"] = str(SCRIPT)
            env["AGENTGUARD_SCRIPT_TEST_DIR"] = str(Path(directory).resolve())
            result = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-File", str(harness)],
                                    capture_output=True, text=True, timeout=30, env=env)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            return result.stdout

    def prefix(self):
        return r'''
$ErrorActionPreference = 'Stop'
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($env:AGENTGUARD_SCRIPT_UNDER_TEST, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw ($errors | ForEach-Object { $_.Message } | Out-String) }
# Load only repository-owned function definitions. Never execute the script's
# entry point, retrieve a token, access Windows channels, or use HTTP.
foreach ($definition in $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
    Invoke-Expression $definition.Extent.Text
}
$Utf8 = New-Object System.Text.UTF8Encoding($false, $true)
$MaxBodyBytes = 1048576
$MaxRetainedBytes = 524288
$MaxEventCharacters = 65536
$script:ChannelHealth = @{}
foreach ($channel in @('Security','Microsoft-Windows-Sysmon/Operational')) { $script:ChannelHealth[$channel] = @{status='not_checked';last_read_utc=$null;last_accepted_utc=$null;accepted_events=[long]0;last_record_id=[long]0;last_error=''} }
$script:LastDelivery = $null
$script:Heartbeat = $null
$script:HeartbeatPath = $null
$script:HeartbeatAcknowledged = $null
$script:HeartbeatError = ''
''' 

    def test_powershell_parses_resource(self):
        self.assertIn("PARSE_OK", self.run_powershell(self.prefix() + "Write-Output 'PARSE_OK'\n"))

    def test_mocked_endpoint_and_event_projection(self):
        body = self.prefix() + r'''
Assert-Endpoint ([Uri]'http://127.0.0.1:8765/api/sources/demo/ingest')
Assert-Endpoint ([Uri]'https://example.invalid/api/sources/demo/ingest')
foreach ($bad in @('http://192.0.2.1/api/sources/demo/ingest', 'https://example.invalid/other', 'https://example.invalid/api/sources/demo/ingest?secret=x')) {
    $rejected = $false
    try { Assert-Endpoint ([Uri]$bad) } catch { $rejected = $true }
    if (-not $rejected) { throw 'Unsafe endpoint accepted.' }
}
$record = [pscustomobject]@{ Id=4720; ProviderName='Microsoft-Windows-Security-Auditing'; LogName='Security'; MachineName='host'; RecordId=[long]7; TimeCreated=[DateTime]::Parse('2026-10-21T09:00:00.1234567Z').ToUniversalTime() }
$record | Add-Member ScriptMethod ToXml { return '<Event><EventData><Data Name="TargetUserName">alice</Data></EventData><UserData><Audit><SubjectUserSid>S-1-5-18</SubjectUserSid></Audit></UserData></Event>' }
$projected = Convert-Event $record
if ($projected.EventData.TargetUserName -ne 'alice' -or $projected.EventData.SubjectUserSid -ne 'S-1-5-18') { throw 'Wrong EventData/UserData projection.' }
if ($projected.TimeCreated -notlike '*.1234567Z' -or $projected.EventRecordID -ne 7) { throw 'Lost event identity or tick precision.' }
Write-Output 'MOCK_PROJECTION_OK'
'''
        self.assertIn("MOCK_PROJECTION_OK", self.run_powershell(body))

    def test_mocked_ack_commits_only_after_success(self):
        body = self.prefix() + r'''
$Endpoint = [Uri]'http://127.0.0.1:8765/api/sources/demo/ingest'
$script:called = 0
$script:saved = $null
function Invoke-RestMethod { param($Uri,$Method,$Body,$ContentType,$Headers,$MaximumRedirection,$TimeoutSec,$ErrorAction) $script:called++; return [pscustomobject]@{accepted=$true;duplicate=$true} }
function Save-State($Value) { $script:saved = Copy-State $Value }
$state = @{ bookmarks=@{Security=@{record_id=1;time_key='ticks:1'}}; round=0; pending=@{body_json='{"batch_id":"stable","events":[],"notices":[]}';batch_id='stable';next_bookmarks=@{Security=@{record_id=2;time_key='ticks:2'}};next_round=1} }
$done = Send-Pending $state 'dummy-test-token'
if ($script:called -ne 1 -or $done.bookmarks.Security.record_id -ne 2 -or $null -ne $done.pending) { throw 'Acknowledgement did not commit.' }
if ($null -eq $state.pending -or $state.bookmarks.Security.record_id -ne 1) { throw 'Input state was changed before caller commit.' }
function Invoke-RestMethod { throw 'Mock network failure' }
$rejected = $false
try { $null = Send-Pending $state 'dummy-test-token' } catch { $rejected=$true }
if (-not $rejected -or $null -eq $state.pending -or $state.bookmarks.Security.record_id -ne 1) { throw 'Failed delivery advanced state.' }
Write-Output 'MOCK_ACK_OK'
'''
        self.assertIn("MOCK_ACK_OK", self.run_powershell(body))

    def test_durable_outbox_restarts_after_network_or_post_ack_commit_failure(self):
        body = self.prefix() + r'''
$Endpoint = [Uri]'http://127.0.0.1:8765/api/sources/demo/ingest'
$StatePath = Join-Path $env:AGENTGUARD_SCRIPT_TEST_DIR 'outbox-state.json'
$payload = '{"batch_id":"stable-id","events":[{"EventID":4720,"EventData":{"TargetUserName":"测试"}}],"notices":[]}'
$state = @{schema_version=1;endpoint=$Endpoint.AbsoluteUri;bookmarks=@{Security=@{record_id=1;time_key='ticks:1'}};round=0;pending=@{body_json=$payload;batch_id='stable-id';next_bookmarks=@{Security=@{record_id=2;time_key='ticks:2'}};next_round=1}}
Save-State $state
if (-not [IO.File]::Exists($StatePath)) { throw 'Outbox was not durable before send.' }
$script:requests = New-Object 'Collections.Generic.List[string]'
$script:mode = 'network-failure'
function Invoke-RestMethod {
    param($Uri,$Method,$Body,$ContentType,$Headers,$MaximumRedirection,$TimeoutSec,$ErrorAction)
    $script:requests.Add([Convert]::ToBase64String($Body))
    if ($script:mode -eq 'network-failure') { throw 'Synthetic network failure' }
    if ($script:mode -eq 'negative-ack') { return [pscustomobject]@{accepted=$false} }
    return [pscustomobject]@{accepted=$true;duplicate=$true}
}
foreach ($failureMode in @('network-failure', 'negative-ack')) {
    $script:mode = $failureMode
    $restart = ConvertTo-Map (ConvertFrom-Json ([IO.File]::ReadAllText($StatePath, $Utf8)))
    $failed = $false
    try { $null = Send-Pending $restart 'dummy-token-only-in-header' } catch { $failed = $true }
    if (-not $failed -or $restart.bookmarks.Security.record_id -ne 1 -or $null -eq $restart.pending) { throw 'Failure advanced a bookmark.' }
}
# Simulate server acknowledgement followed by failed local commit. Restore the
# real writer afterward to validate actual File.Replace on the next retry.
$script:originalSave = (Get-Command Save-State).ScriptBlock
function Save-State($Value) { if ($null -eq $Value.pending) { throw 'Synthetic post-ack disk failure' }; & $script:originalSave $Value }
$script:mode = 'accepted'
$restart = ConvertTo-Map (ConvertFrom-Json ([IO.File]::ReadAllText($StatePath, $Utf8)))
$failed = $false
try { $null = Send-Pending $restart 'dummy-token-only-in-header' } catch { $failed = $true }
if (-not $failed) { throw 'Commit failure was hidden.' }
$disk = ConvertTo-Map (ConvertFrom-Json ([IO.File]::ReadAllText($StatePath, $Utf8)))
if ($disk.bookmarks.Security.record_id -ne 1 -or $null -eq $disk.pending) { throw 'Post-ack failure lost its outbox.' }
Set-Item Function:Save-State $script:originalSave
$done = Send-Pending $disk 'dummy-token-only-in-header'
$finalText = [IO.File]::ReadAllText($StatePath, $Utf8)
$final = ConvertTo-Map (ConvertFrom-Json $finalText)
if ($null -ne $final.pending -or $final.bookmarks.Security.record_id -ne 2) { throw 'Successful retry did not atomically commit.' }
if ($script:requests.Count -ne 4 -or @($script:requests | Select-Object -Unique).Count -ne 1) { throw 'Restart did not resend identical body bytes.' }
if ($finalText.Contains('dummy-token-only-in-header')) { throw 'Bearer token reached persisted state.' }
Write-Output 'DURABLE_OUTBOX_OK'
'''
        self.assertIn("DURABLE_OUTBOX_OK", self.run_powershell(body))

    def test_mocked_channel_budget_fits_receiver_and_oversized_event_blocks(self):
        body = self.prefix() + r'''
$StartPosition = 'beginning'
$Channels = @('Security')
$script:records = @()
for ($i=1; $i -le 200; $i++) {
    $record = [pscustomobject]@{Id=4720;ProviderName='Microsoft-Windows-Security-Auditing';LogName='Security';MachineName='host';RecordId=[long]$i;TimeCreated=[DateTime]::Parse('2026-10-21T09:00:00Z').ToUniversalTime().AddSeconds($i);Payload=('x' * 3000)}
    $record | Add-Member ScriptMethod ToXml { return '<Event><EventData><Data Name="Details">' + $this.Payload + '</Data></EventData></Event>' }
    $record | Add-Member ScriptMethod Dispose { }
    $script:records += ,$record
}
function Get-WinEvent {
    param($ListLog,$ErrorAction)
    $metadata = [pscustomobject]@{IsEnabled=$true}
    $metadata | Add-Member ScriptMethod Dispose { }
    return $metadata
}
function Get-Events {
    param($Channel,$XPath='*',$Limit=1,$Oldest=$false)
    if ($XPath -eq '*') { if ($Oldest) {return $script:records[0]}; return $script:records[-1] }
    if ($XPath -match 'EventRecordID = ([0-9]+)') { return $script:records[[int]$Matches[1]-1] }
    return @($script:records | Select-Object -First $Limit)
}
$state = @{bookmarks=@{};round=0}
$pending = New-Pending $state
$payload = ConvertFrom-Json $pending.body_json
if ($payload.events.Count -le 1 -or $payload.events.Count -ge 200) { throw 'Channel byte budget did not defer whole events.' }
if ($Utf8.GetByteCount($pending.body_json) -ge 524288) { throw 'Pending body cannot fit the receiver window.' }
if ($pending.next_bookmarks.Security.record_id -ne $payload.events.Count) { throw 'Bookmark skipped deferred records.' }
$script:records = @($script:records[0])
$script:records[0].Payload = 'x' * 65536
$blocked = $false
try { $null = Get-ChannelBatch 'Security' $null 507904 } catch { $blocked = $_.Exception.Message -eq 'AGENTGUARD:event_too_large' }
if (-not $blocked) { throw 'Oversized individual event was not explicitly blocked.' }
Write-Output 'CHANNEL_BUDGET_OK'
'''
        self.assertIn("CHANNEL_BUDGET_OK", self.run_powershell(body))


if __name__ == "__main__":
    unittest.main()
