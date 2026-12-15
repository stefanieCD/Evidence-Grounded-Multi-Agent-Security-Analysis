#requires -Version 5.1
# Shared local deployment helpers. No downloads, event commands or audit-policy changes.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$script:DeploymentUtf8 = New-Object System.Text.UTF8Encoding($false, $true)

function Assert-WindowsAdministrator {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Windows is required; this is not a Windows-host validation result.' }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run PowerShell as Administrator.' }
    } finally { $identity.Dispose() }
}

function Assert-DeploymentPath([string]$Path) {
    if (-not [IO.Path]::IsPathRooted($Path) -or $Path.StartsWith('\\') -or $Path.Contains('"') -or $Path -match '[\r\n]' -or $Path.Substring(2).Contains(':')) { throw 'Use a local absolute path without alternate streams or control characters.' }
    $current = [IO.Path]::GetFullPath($Path)
    while ($current) {
        if (([IO.File]::Exists($current) -or [IO.Directory]::Exists($current)) -and (([IO.File]::GetAttributes($current) -band [IO.FileAttributes]::ReparsePoint) -ne 0)) { throw 'Deployment paths cannot contain links or reparse points.' }
        $parent = [IO.Path]::GetDirectoryName($current)
        if ($parent -eq $current) { break }
        $current = $parent
    }
}

function Read-DeploymentConfig([string]$Path) {
    $Path = [IO.Path]::GetFullPath($Path)
    Assert-DeploymentPath $Path
    if ((Get-Item -LiteralPath $Path).Length -gt 65536) { throw 'Configuration exceeds 64 KiB.' }
    $value = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($Path, $script:DeploymentUtf8))
    $config = @{}
    foreach ($property in $value.PSObject.Properties) { $config[$property.Name] = $property.Value }
    $allowed = @('schema_version','source_id','endpoint','heartbeat_endpoint','channels','poll_seconds','start_position','server_certificate_sha256')
    foreach ($key in $config.Keys) { if ($key -notin $allowed) { throw 'Unknown deployment configuration field.' } }
    if ($config.schema_version -ne 1 -or $config.source_id -notmatch '^[A-Za-z0-9_-]{1,80}$') { throw 'Invalid configuration version or source ID.' }
    $endpoint = [Uri]$config.endpoint
    if (-not $endpoint.IsAbsoluteUri -or $endpoint.UserInfo -or $endpoint.Query -or $endpoint.Fragment -or $endpoint.AbsolutePath -ne ('/api/sources/' + $config.source_id + '/ingest')) { throw 'Deployment requires the exact source ingest endpoint.' }
    $address = $null
    $literal = [Net.IPAddress]::TryParse($endpoint.DnsSafeHost.Trim('[',']'),[ref]$address)
    if ($endpoint.Scheme -ne 'https' -and ($endpoint.Scheme -ne 'http' -or -not $literal -or -not [Net.IPAddress]::IsLoopback($address))) { throw 'Remote deployment requires HTTPS; HTTP is permitted only for a literal loopback IP.' }
    if ($config.ContainsKey('heartbeat_endpoint') -and $config.heartbeat_endpoint -ne ($endpoint.AbsoluteUri -replace '/ingest$', '/heartbeat')) { throw 'Heartbeat must use the same HTTPS origin and source ID.' }
    if ($config.channels -isnot [Array] -or $config.channels.Count -lt 1 -or $config.channels.Count -gt 2 -or @($config.channels | Select-Object -Unique).Count -ne $config.channels.Count) { throw 'Configure one or two distinct Windows channels.' }
    foreach ($channel in $config.channels) { if ($channel -notin @('Security','Microsoft-Windows-Sysmon/Operational')) { throw 'Unsupported channel.' } }
    if ($config.poll_seconds -isnot [long] -and $config.poll_seconds -isnot [int]) { throw 'poll_seconds must be an integer.' }
    if ($config.poll_seconds -lt 1 -or $config.poll_seconds -gt 300 -or $config.start_position -notin @('end','beginning')) { throw 'Invalid poll interval or start position.' }
    if ($config.ContainsKey('server_certificate_sha256') -and $config.server_certificate_sha256 -notmatch '^[a-fA-F0-9]{64}$') { throw 'Invalid certificate fingerprint.' }
    return $config
}

function Get-DeploymentDirectory($Config) {
    $directory = Join-Path (Join-Path $env:ProgramData 'AgentGuard') $Config.source_id
    Assert-DeploymentPath $directory
    return $directory
}

function Protect-DeploymentDirectory([string]$Path) {
    Assert-DeploymentPath $Path
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))
    foreach ($sid in @('S-1-5-18','S-1-5-32-544')) {
        $rule = New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier($sid)), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Protect-DeploymentFile([string]$Path) {
    Assert-DeploymentPath $Path
    $acl = New-Object Security.AccessControl.FileSecurity
    $acl.SetAccessRuleProtection($true,$false)
    $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))
    foreach ($sid in @('S-1-5-18','S-1-5-32-544')) {
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier($sid)),'FullControl','Allow')))
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Assert-ProtectedFile([string]$Path) {
    Assert-DeploymentPath $Path
    $acl = Get-Acl -LiteralPath $Path
    foreach ($rule in $acl.Access) {
        $sid=$rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
        if ($rule.AccessControlType -eq 'Allow' -and $sid -notin @('S-1-5-18','S-1-5-32-544')) { throw 'An installed file grants access outside SYSTEM/Administrators.' }
    }
}

function Assert-ProtectedDeployment([string]$Path) {
    Assert-DeploymentPath $Path
    $acl = Get-Acl -LiteralPath $Path
    if (-not $acl.AreAccessRulesProtected) { throw 'Deployment directory must have protected SYSTEM/Administrators ACLs.' }
    foreach ($rule in $acl.Access) {
        $sid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
        if ($rule.AccessControlType -eq 'Allow' -and $sid -notin @('S-1-5-18','S-1-5-32-544')) { throw 'Deployment directory grants access outside SYSTEM/Administrators.' }
    }
}

function Write-DeploymentJson([string]$Path, $Value) {
    Assert-DeploymentPath $Path
    $bytes = $script:DeploymentUtf8.GetBytes((ConvertTo-Json -InputObject $Value -Depth 12))
    $temporary = Join-Path ([IO.Path]::GetDirectoryName($Path)) ([IO.Path]::GetRandomFileName())
    try {
        $stream = New-Object IO.FileStream($temporary, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try { $stream.Write($bytes,0,$bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
        if ([IO.File]::Exists($Path)) { [IO.File]::Replace($temporary,$Path,[NullString]::Value) } else { [IO.File]::Move($temporary,$Path) }
    } finally { if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) } }
}

function Get-ChannelPreflight([string[]]$Channels) {
    $result = [ordered]@{}
    foreach ($channel in $Channels) {
        $metadata = $null
        try {
            $metadata = Get-WinEvent -ListLog $channel -ErrorAction Stop
            if (-not $metadata.IsEnabled) { $result[$channel] = @{status='disabled';readable=$false}; continue }
            try {
                $events = @(Get-WinEvent -LogName $channel -MaxEvents 1 -ErrorAction Stop)
                foreach ($event in $events) { $event.Dispose() }
            } catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw } }
            $result[$channel] = @{status='ok';readable=$true;record_count=[long]$metadata.RecordCount}
        } catch {
            $code = 'error'
            if ($_.FullyQualifiedErrorId -like 'NoMatchingLogsFound*') { $code = 'missing' }
            elseif ($_.CategoryInfo.Category -in @('PermissionDenied','SecurityError') -or $_.Exception -is [UnauthorizedAccessException]) { $code = 'access_denied' }
            $result[$channel] = @{status=$code;readable=$false}
        } finally { if ($null -ne $metadata) { $metadata.Dispose() } }
    }
    return $result
}

function Get-SysmonServices {
    return @(Get-Service -Name 'Sysmon','Sysmon64','Sysmon64a' -ErrorAction SilentlyContinue | ForEach-Object { @{name=$_.Name;status=$_.Status.ToString()} })
}

function Read-DerLength([byte[]]$Bytes, [ref]$Offset) {
    if ($Offset.Value -ge $Bytes.Length) { throw 'Invalid certificate SAN encoding.' }
    $first = [int]$Bytes[$Offset.Value]; $Offset.Value++
    if ($first -lt 128) { return $first }
    $count = $first -band 127
    if ($count -lt 1 -or $count -gt 4 -or ($Offset.Value + $count) -gt $Bytes.Length) { throw 'Invalid certificate SAN length.' }
    $length = [long]0
    for ($i=0; $i -lt $count; $i++) { $length = ($length * 256) + $Bytes[$Offset.Value]; $Offset.Value++ }
    if ($length -gt $Bytes.Length) { throw 'Invalid certificate SAN boundary.' }
    return [int]$length
}

function Test-CertificateHostname($Certificate, [Uri]$Endpoint) {
    $extensions = @($Certificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' })
    if ($extensions.Count -ne 1) { return $false }
    $data = [byte[]]$extensions[0].RawData
    if ($data.Length -lt 2 -or $data[0] -ne 48) { throw 'Invalid certificate SAN sequence.' }
    $offset = 1
    $length = Read-DerLength $data ([ref]$offset)
    if (($offset + $length) -ne $data.Length) { throw 'Invalid certificate SAN sequence length.' }
    $hostName = $Endpoint.DnsSafeHost.Trim('[',']')
    $address = $null
    $isIp = [Net.IPAddress]::TryParse($hostName,[ref]$address)
    while ($offset -lt $data.Length) {
        $tag = $data[$offset]; $offset++
        $length = Read-DerLength $data ([ref]$offset)
        if (($offset + $length) -gt $data.Length) { throw 'Invalid certificate SAN value boundary.' }
        if (-not $isIp -and $tag -eq 130) {
            $dnsName = [Text.Encoding]::ASCII.GetString($data,$offset,$length)
            if ($dnsName -ieq $hostName) { return $true }
        }
        if ($isIp -and $tag -eq 135 -and $length -in @(4,16)) {
            $bytes = New-Object byte[] $length
            [Array]::Copy($data,$offset,$bytes,0,$length)
            $candidate = New-Object Net.IPAddress(,$bytes)
            if ($candidate.Equals($address)) { return $true }
        }
        $offset += $length
    }
    return $false
}

function Test-LeafCertificate([string]$Path, $Config) {
    if (-not $Config.ContainsKey('server_certificate_sha256')) { throw 'Explicit trusted certificate requires an expected SHA-256 fingerprint in configuration.' }
    Assert-DeploymentPath ([IO.Path]::GetFullPath($Path))
    $certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new([IO.File]::ReadAllBytes([IO.Path]::GetFullPath($Path)))
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $fingerprint = [BitConverter]::ToString($sha.ComputeHash($certificate.RawData)).Replace('-','').ToLowerInvariant() } finally { $sha.Dispose() }
    if ($fingerprint -ne $Config.server_certificate_sha256.ToLowerInvariant()) { $certificate.Dispose(); throw 'Certificate fingerprint mismatch.' }
    if ($certificate.HasPrivateKey -or $certificate.Subject -ne $certificate.Issuer -or $certificate.NotBefore.ToUniversalTime() -gt [DateTime]::UtcNow -or $certificate.NotAfter.ToUniversalTime() -le [DateTime]::UtcNow) { $certificate.Dispose(); throw 'Certificate must be a currently valid self-signed public leaf certificate.' }
    $constraints = @($certificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.19' })
    if ($constraints.Count -ne 1) { $certificate.Dispose(); throw 'Certificate must declare CA:false.' }
    $basic = New-Object Security.Cryptography.X509Certificates.X509BasicConstraintsExtension($constraints[0],$constraints[0].Critical)
    if ($basic.CertificateAuthority) { $certificate.Dispose(); throw 'Importing a CA certificate is not supported by this deployment.' }
    # The full SAN and hostname are validated by Windows TLS for every request.
    # Require an SAN extension; never accept a certificate containing only a CN.
    if (@($certificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' }).Count -ne 1) { $certificate.Dispose(); throw 'A subjectAltName extension is required.' }
    if (-not (Test-CertificateHostname $certificate ([Uri]$Config.endpoint))) { $certificate.Dispose(); throw 'Certificate SAN does not match the configured endpoint host.' }
    return $certificate
}
