#requires -Version 5.1
[CmdletBinding(SupportsShouldProcess=$true)]
param([string]$ConfigPath = (Join-Path $PSScriptRoot 'config.json'), [switch]$RemoveTrustedCertificate)
. (Join-Path $PSScriptRoot 'windows-common.ps1')
Assert-WindowsAdministrator
$config = Read-DeploymentConfig $ConfigPath
$directory = Get-DeploymentDirectory $config
Assert-ProtectedDeployment $directory
$taskName = 'AgentGuard-' + $config.source_id
if (-not $PSCmdlet.ShouldProcess($taskName,'Stop/unregister collector and delete protected ingest credential; preserve evidence and bookmarks')) { return }
if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) {
    Stop-ScheduledTask -TaskName $taskName
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
}
# A running task can take a short time to stop. Do not delete its credential
# until its collector lock is released; no event/state file is removed.
$stateLock = Join-Path $directory 'collector-state.json.lock'
Assert-DeploymentPath $stateLock
$handle = New-Object IO.FileStream($stateLock,[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
try {
    $secret = Join-Path $directory 'token.dpapi'
    Assert-DeploymentPath $secret
    if ([IO.File]::Exists($secret)) { [IO.File]::Delete($secret) }
} finally { $handle.Dispose() }
if ($RemoveTrustedCertificate) {
    $path = Join-Path $directory 'installation.json'
    Assert-DeploymentPath $path
    $installation = ConvertFrom-Json ([IO.File]::ReadAllText($path,$script:DeploymentUtf8))
    if ($null -ne $installation.certificate -and $installation.certificate.added_by_install) {
        $store = New-Object Security.Cryptography.X509Certificates.X509Store('Root','LocalMachine')
        try {
            $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
            foreach ($certificate in $store.Certificates.Find([Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint,$installation.certificate.thumbprint,$false)) { $store.Remove($certificate) }
        } finally { $store.Close() }
    }
}
Write-Output 'Collector removed and ingest credential deleted. Local bookmarks/outbox and Sysmon/audit settings were preserved.'
