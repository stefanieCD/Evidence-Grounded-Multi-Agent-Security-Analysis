#requires -Version 5.1
[CmdletBinding()]
param([string]$ConfigPath = (Join-Path $PSScriptRoot 'config.json'))
. (Join-Path $PSScriptRoot 'windows-common.ps1')
Assert-WindowsAdministrator
$config = Read-DeploymentConfig $ConfigPath
$directory = Get-DeploymentDirectory $config
$task = Get-ScheduledTask -TaskName ('AgentGuard-' + $config.source_id) -ErrorAction SilentlyContinue
$taskInfo = $null
if ($null -ne $task) { $taskInfo = Get-ScheduledTaskInfo -TaskName $task.TaskName }
$status = $null
$statusPath = Join-Path $directory 'status.json'
Assert-DeploymentPath $statusPath
if ([IO.File]::Exists($statusPath) -and (Get-Item -LiteralPath $statusPath).Length -lt 65536) { $status = ConvertFrom-Json ([IO.File]::ReadAllText($statusPath,$script:DeploymentUtf8)) }
$result = [ordered]@{source_id=$config.source_id;host=[Environment]::MachineName;os=[Environment]::OSVersion.VersionString;channels=(Get-ChannelPreflight $config.channels);sysmon_services=@(Get-SysmonServices);task_installed=($null -ne $task);collector_status=$status;status_stale=$true}
if ($null -ne $task) { $result.task_state=$task.State.ToString(); $result.last_task_result=$taskInfo.LastTaskResult }
if ($null -ne $status -and $status.PSObject.Properties.Name -contains 'updated_utc') { $result.status_stale=(([DateTime]::UtcNow-[DateTime]::Parse($status.updated_utc).ToUniversalTime()).TotalSeconds -gt [Math]::Max(60,3*$config.poll_seconds)) }
$result | ConvertTo-Json -Depth 12 | Write-Output
