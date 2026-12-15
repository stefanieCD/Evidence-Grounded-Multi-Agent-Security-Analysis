#requires -Version 5.1
[CmdletBinding()]
param([string]$ConfigPath = (Join-Path $PSScriptRoot 'config.json'), [switch]$Once)
. (Join-Path $PSScriptRoot 'windows-common.ps1')
Assert-WindowsAdministrator
$config = Read-DeploymentConfig $ConfigPath
$directory = Get-DeploymentDirectory $config
Assert-ProtectedDeployment $directory
foreach ($name in @('config.json','token.dpapi','windows.ps1','windows-common.ps1','windows-run.ps1')) { Assert-ProtectedFile (Join-Path $directory $name) }
if ([IO.Path]::GetFullPath($ConfigPath) -ne (Join-Path $directory 'config.json')) { throw 'Run the installed protected configuration.' }
$parameters = @{Endpoint=[Uri]$config.endpoint;StatePath=(Join-Path $directory 'collector-state.json');TokenFile=(Join-Path $directory 'token.dpapi');StatusPath=(Join-Path $directory 'status.json');Channels=$config.channels;PollSeconds=[int]$config.poll_seconds;StartPosition=$config.start_position}
if ($config.ContainsKey('heartbeat_endpoint')) { $parameters.HeartbeatEndpoint = [Uri]$config.heartbeat_endpoint }
if ($Once) { $parameters.Once = $true }
try { & (Join-Path $directory 'windows.ps1') @parameters } catch { Write-Error 'Collector stopped; protected outbox is retained. Run windows-check.ps1 for sanitized diagnostics.'; exit 1 }
