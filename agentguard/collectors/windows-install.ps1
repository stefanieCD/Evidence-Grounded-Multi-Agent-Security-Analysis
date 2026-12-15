#requires -Version 5.1
[CmdletBinding()]
param([string]$ConfigPath = (Join-Path $PSScriptRoot 'config.json'), [string]$TrustedCertificatePath, [switch]$AllowMissingChannel)
. (Join-Path $PSScriptRoot 'windows-common.ps1')
Assert-WindowsAdministrator
$config = Read-DeploymentConfig $ConfigPath
$directory = Get-DeploymentDirectory $config
$channels = Get-ChannelPreflight $config.channels
$preflight = [ordered]@{platform='Windows';administrator=$true;channels=$channels;sysmon_services=@(Get-SysmonServices)}
$preflight | ConvertTo-Json -Depth 6 | Write-Output
$unready = @($channels.Keys | Where-Object { -not $channels[$_].readable })
if ($unready.Count -and -not $AllowMissingChannel) { throw 'Required channel unavailable. Install/configure Sysmon explicitly from https://learn.microsoft.com/sysinternals/downloads/sysmon or fix Security read access, then rerun. No auditing or Sysmon settings were changed.' }
$taskName = 'AgentGuard-' + $config.source_id
$existingState = Join-Path $directory 'collector-state.json'
Assert-DeploymentPath $existingState
if ([IO.File]::Exists($existingState)) {
    if ((Get-Item -LiteralPath $existingState).Length -gt 8388608) { throw 'Existing collector state exceeds 8 MiB.' }
    $old = ConvertFrom-Json ([IO.File]::ReadAllText($existingState,$script:DeploymentUtf8))
    if ($old.endpoint -ne $config.endpoint) { throw 'Existing bookmarks/outbox belong to another endpoint. Provision a new source ID instead of overwriting them.' }
}
if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) { throw 'Collector task already exists; stop/uninstall it before updating configuration. Existing bookmarks and outbox are preserved.' }
$certificate = $null
if ($TrustedCertificatePath) { $certificate = Test-LeafCertificate $TrustedCertificatePath $config }
if ([IO.Directory]::Exists($directory)) { Assert-ProtectedDeployment $directory }
$null = [IO.Directory]::CreateDirectory($directory)
Protect-DeploymentDirectory $directory
$registered = $false
$tokenBytes = $null
$token = $null
$secure = $null
try {
    foreach ($name in @('windows.ps1','windows-common.ps1','windows-run.ps1','windows-check.ps1','windows-uninstall.ps1')) {
        $source = Join-Path $PSScriptRoot $name
        Assert-DeploymentPath ([IO.Path]::GetFullPath($source))
        if (-not [IO.File]::Exists($source)) { throw 'Deployment bundle is incomplete.' }
        $target = Join-Path $directory $name
        Assert-DeploymentPath $target
        if ([IO.File]::Exists($target)) { Protect-DeploymentFile $target }
        Copy-Item -LiteralPath $source -Destination $target -Force
        Protect-DeploymentFile $target
    }
    $token = [Environment]::GetEnvironmentVariable('AGENTGUARD_INGEST_TOKEN','Process')
    if (-not $token) {
        $secure = Read-Host 'Source ingest token (stored only as machine-protected DPAPI data)' -AsSecureString
        $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
        try { $token = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer) }
    }
    if (-not $token -or $token -match '[\r\n]' -or $token.Length -gt 4096) { throw 'Invalid source ingest token.' }
    Add-Type -AssemblyName System.Security
    $tokenBytes = $script:DeploymentUtf8.GetBytes($token)
    $protected = [Security.Cryptography.ProtectedData]::Protect($tokenBytes,$null,[Security.Cryptography.DataProtectionScope]::LocalMachine)
    $secretPath = Join-Path $directory 'token.dpapi'
    Assert-DeploymentPath $secretPath
    if ([IO.File]::Exists($secretPath)) { Protect-DeploymentFile $secretPath }
    [IO.File]::WriteAllBytes($secretPath,$protected)
    Protect-DeploymentFile $secretPath
    [Array]::Clear($protected,0,$protected.Length)
    Write-DeploymentJson (Join-Path $directory 'config.json') $config
    Protect-DeploymentFile (Join-Path $directory 'config.json')
    $trust = $null
    if ($null -ne $certificate) {
        $store = New-Object Security.Cryptography.X509Certificates.X509Store('Root','LocalMachine')
        try {
            $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
            $already = $store.Certificates.Find([Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint,$certificate.Thumbprint,$false).Count -gt 0
            if (-not $already) { $store.Add($certificate) }
            $trust = @{thumbprint=$certificate.Thumbprint;added_by_install=(-not $already);sha256=$config.server_certificate_sha256}
        } finally { $store.Close() }
    }
    Write-DeploymentJson (Join-Path $directory 'installation.json') @{schema_version=1;source_id=$config.source_id;task_name=$taskName;installed_utc=[DateTime]::UtcNow.ToString('o');certificate=$trust}
    $exe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $arguments = '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + (Join-Path $directory 'windows-run.ps1') + '" -ConfigPath "' + (Join-Path $directory 'config.json') + '"'
    $action = New-ScheduledTaskAction -Execute $exe -Argument $arguments -WorkingDirectory $directory
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    $null = Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'AgentGuard Security and Sysmon read-only collector; persistent acknowledged outbox.'
    $registered = $true
    Start-ScheduledTask -TaskName $taskName
    Write-Output ('Installed and started ' + $taskName + '. Check status with windows-check.ps1; host connectivity is confirmed only after a server heartbeat acknowledgement.')
} catch {
    if (-not $registered -and [IO.File]::Exists((Join-Path $directory 'token.dpapi'))) { [IO.File]::Delete((Join-Path $directory 'token.dpapi')) }
    throw 'Installation failed. Existing bookmarks/outbox were retained; inspect preflight and task status locally. No token is printed.'
} finally {
    if ($null -ne $tokenBytes) { [Array]::Clear($tokenBytes,0,$tokenBytes.Length) }
    $token = $null
    if ($null -ne $secure) { $secure.Dispose() }
    if ($null -ne $certificate) { $certificate.Dispose() }
}
