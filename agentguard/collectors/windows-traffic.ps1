#requires -Version 5.1
<#
Bounded, read-only packet capture through an already installed Wireshark tshark.
No downloads, Npcap installation, elevation, firewall/audit changes, or global
pktmon/netsh sessions. Only this process's child is stopped in finally. Classic
PCAP can be tailed by AgentGuard on the same machine or imported after transfer.
Not yet validated against a live Windows capture device in this release.
#>
[CmdletBinding()]
param(
    [switch]$ListInterfaces,
    [int]$InterfaceIndex = 0,
    [string[]]$Hosts = @(),
    [int[]]$Ports = @(),
    [ValidateSet('tcp', 'udp', 'any')][string]$Protocol = 'tcp',
    [ValidateRange(1, 600)][int]$DurationSeconds = 120,
    [ValidateRange(1, 50000)][int]$PacketLimit = 5000,
    [Parameter(Mandatory = $false)][string]$OutputPath
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw 'This collector requires Windows and an existing Wireshark/Npcap installation.'
}
$TsharkPath = Join-Path $env:ProgramFiles 'Wireshark\tshark.exe'
if (-not [IO.File]::Exists($TsharkPath)) { throw 'Install/configure Wireshark and Npcap separately; tshark.exe was not found in Program Files.' }
$signature = Get-AuthenticodeSignature -LiteralPath $TsharkPath
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'Wireshark') {
    throw 'The installed tshark signature is not a recognized valid Wireshark publisher.'
}
$interfaces = @(& $TsharkPath -D 2>&1)
if ($LASTEXITCODE -ne 0) { throw 'Cannot enumerate capture devices; check existing Npcap/device permissions.' }
if ($ListInterfaces) { $interfaces; return }
if ($InterfaceIndex -lt 1 -or $InterfaceIndex -gt 9999) { throw 'Explicitly select a capture device using -InterfaceIndex.' }
if (-not ($interfaces | Where-Object { $_ -match ('^' + $InterfaceIndex + '\.\s') })) { throw 'Select an interface index listed by -ListInterfaces.' }
if (($Hosts.Count -eq 0 -and $Ports.Count -eq 0) -or $Hosts.Count -gt 16 -or $Ports.Count -gt 16) {
    throw 'Specify at least one explicit IP or port; each list is limited to 16 entries.'
}
$hostTerms = @()
foreach ($value in $Hosts) {
    $parsed = $null
    if (-not [Net.IPAddress]::TryParse($value, [ref]$parsed)) { throw 'Hosts must contain literal IPv4/IPv6 addresses.' }
    $hostTerms += 'host ' + $parsed.ToString()
}
$portTerms = @()
foreach ($port in $Ports) {
    if ($port -lt 1 -or $port -gt 65535) { throw 'Ports must be between 1 and 65535.' }
    $portTerms += 'port ' + $port
}
$terms = @()
if ($Protocol -ne 'any') { $terms += $Protocol }
if ($hostTerms.Count) { $terms += '(' + ($hostTerms -join ' or ') + ')' }
if ($portTerms.Count) { $terms += '(' + ($portTerms -join ' or ') + ')' }
$filter = $terms -join ' and '
if (-not $OutputPath -or -not [IO.Path]::IsPathRooted($OutputPath) -or $OutputPath.StartsWith('\\') -or
    [IO.Path]::GetExtension($OutputPath) -ne '.pcap' -or $OutputPath.IndexOf('"') -ge 0) {
    throw 'OutputPath must be an explicit local absolute .pcap path.'
}
$fullPath = [IO.Path]::GetFullPath($OutputPath)
if ([IO.File]::Exists($fullPath)) { throw 'Output file already exists; existing evidence will not be overwritten.' }
$parent = [IO.Path]::GetDirectoryName($fullPath)
if (-not [IO.Directory]::Exists($parent)) { throw 'Create a protected local output directory first.' }
$cursor = $parent
while ($cursor) {
    if (([IO.File]::GetAttributes($cursor) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Output path cannot traverse a reparse point.' }
    $next = [IO.Path]::GetDirectoryName($cursor)
    if ($next -eq $cursor) { break }
    $cursor = $next
}
$drive = New-Object IO.DriveInfo([IO.Path]::GetPathRoot($fullPath))
if ($drive.DriveType -eq [IO.DriveType]::Network -or $drive.AvailableFreeSpace -lt (96MB)) { throw 'Use a local volume with at least 96 MiB available.' }
# All argv entries are validated before Windows command-line quoting. No command
# interpreter is involved, and packet data cannot influence any command argument.
$arguments = @('-n','-p','-l','-i', [string]$InterfaceIndex, '-s','256','-F','pcap',
               '-a',('duration:' + $DurationSeconds), '-a','filesize:32768',
               '-c',[string]$PacketLimit,'-f',$filter,'-w',$fullPath)
$info = New-Object Diagnostics.ProcessStartInfo
$info.FileName = $TsharkPath
$info.UseShellExecute = $false
$info.CreateNoWindow = $true
foreach ($name in @($info.EnvironmentVariables.Keys)) {
    if ([string]$name -like 'AGENTGUARD_*') { $info.EnvironmentVariables.Remove([string]$name) }
}
$info.Arguments = (($arguments | ForEach-Object { '"' + $_.Replace('"', '\"') + '"' }) -join ' ')
$process = New-Object Diagnostics.Process
$process.StartInfo = $info
$started = $false
try {
    if (-not $process.Start()) { throw 'Could not start the selected packet capture process.' }
    $started = $true
    Write-Output ('Capturing to ' + $fullPath + '; filter: ' + $filter + '; snaplen: 256; packet limit: ' + $PacketLimit)
    if (-not $process.WaitForExit(($DurationSeconds + 10) * 1000)) {
        $process.Kill(); $process.WaitForExit(); throw 'Capture deadline exceeded; only this collector child was stopped.'
    }
    if ($process.ExitCode -ne 0) { throw 'Capture tool failed. Existing permissions are unchanged; inspect tshark diagnostics.' }
    Write-Output 'Capture completed. Associate this original PCAP with the Windows/Sysmon source from the same host and time range.'
} finally {
    if ($started -and -not $process.HasExited) { $process.Kill(); $process.WaitForExit() }
    $process.Dispose()
}
