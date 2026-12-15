#requires -Version 5.1
<#
AgentGuard read-only Windows Event Log collector. PowerShell 5.1 / 7 syntax.
No audit policy changes, Sysmon installation, command execution from events,
or automatic remediation. Only the explicitly configured ingest endpoint is used.
State/outbox contains selected event data, but never the bearer token. Protect
that local directory. A clear/retention race cannot be made lossless by polling.
This resource has not been validated against a live Windows host in this release.
Official API: https://learn.microsoft.com/powershell/module/microsoft.powershell.diagnostics/get-winevent
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][Uri]$Endpoint,
    [ValidateSet('end', 'beginning')][string]$StartPosition = 'end',
    [string]$StatePath = "$env:LOCALAPPDATA\AgentGuard\collector-state.json",
    [ValidateSet('Security', 'Microsoft-Windows-Sysmon/Operational')]
    [string[]]$Channels = @('Security', 'Microsoft-Windows-Sysmon/Operational'),
    [ValidateRange(1, 300)][int]$PollSeconds = 5,
    [string]$TokenFile,
    [string]$StatusPath,
    [Uri]$HeartbeatEndpoint,
    [switch]$Once
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$MaxBodyBytes = 1048576
$MaxRetainedBytes = 524288
$MaxEventCharacters = 65536
$Utf8 = New-Object System.Text.UTF8Encoding($false, $true)
$script:ChannelHealth = @{}
$script:LastDelivery = $null
$script:Heartbeat = $null
$script:HeartbeatPath = $null
$script:HeartbeatAcknowledged = $null
$script:HeartbeatError = ''
foreach ($channel in $Channels) { $script:ChannelHealth[$channel] = @{status='not_checked';last_read_utc=$null;last_accepted_utc=$null;accepted_events=[long]0;last_record_id=[long]0;last_error=''} }

function Assert-Endpoint([Uri]$Value) {
    if (-not $Value.IsAbsoluteUri -or $Value.UserInfo -or $Value.Query -or $Value.Fragment -or
        $Value.AbsolutePath -notmatch '^/api/sources/[A-Za-z0-9_-]{1,80}/ingest$') {
        throw 'Endpoint must be the exact /api/sources/{id}/ingest URL, without credentials, query or fragment.'
    }
    if ($Value.Scheme -eq 'https') { return }
    $address = $null
    $literal = [Net.IPAddress]::TryParse($Value.DnsSafeHost.Trim('[', ']'), [ref]$address)
    if ($Value.Scheme -ne 'http' -or -not $literal -or -not [Net.IPAddress]::IsLoopback($address)) {
        throw 'Plain HTTP is allowed only for a literal loopback IP. Use HTTPS for a remote endpoint.'
    }
}

function ConvertTo-Map($Value) {
    if ($null -eq $Value) { return $null }
    if ($Value -is [Management.Automation.PSCustomObject]) {
        $result = @{}
        foreach ($property in $Value.PSObject.Properties) { $result[$property.Name] = ConvertTo-Map $property.Value }
        return $result
    }
    if ($Value -is [Collections.IDictionary]) {
        $result = @{}
        foreach ($key in $Value.Keys) { $result[$key] = ConvertTo-Map $Value[$key] }
        return $result
    }
    if ($Value -is [Array]) {
        $result = @()
        foreach ($item in $Value) { $result += ,(ConvertTo-Map $item) }
        return ,$result
    }
    return $Value
}

function Copy-State($Value) {
    return ConvertTo-Map (ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $Value -Depth 16 -Compress))
}

function Assert-StatePath([string]$Value) {
    if (-not [IO.Path]::IsPathRooted($Value) -or $Value.StartsWith('\\')) { throw 'StatePath must be a local absolute path.' }
    $current = [IO.Path]::GetFullPath($Value)
    while ($current) {
        if ([IO.File]::Exists($current) -or [IO.Directory]::Exists($current)) {
            if (([IO.File]::GetAttributes($current) -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw 'StatePath cannot pass through a symbolic link or reparse point.'
            }
        }
        $parent = [IO.Path]::GetDirectoryName($current)
        if ($parent -eq $current) { break }
        $current = $parent
    }
}

function Save-State($Value) {
    Assert-StatePath $StatePath
    $json = ConvertTo-Json -InputObject $Value -Depth 16 -Compress
    $bytes = $Utf8.GetBytes($json)
    if ($bytes.Length -gt 8388608) { throw 'State/outbox exceeds the 8 MiB local safety limit.' }
    $temporary = Join-Path ([IO.Path]::GetDirectoryName($StatePath)) ([IO.Path]::GetRandomFileName())
    $stream = $null
    try {
        $stream = New-Object IO.FileStream($temporary, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush($true)
        $stream.Dispose()
        $stream = $null
        # PowerShell can coerce $null to an empty string for this overload;
        # NullString passes an actual CLR null backup path on both runtimes.
        if ([IO.File]::Exists($StatePath)) { [IO.File]::Replace($temporary, $StatePath, [NullString]::Value) }
        else { [IO.File]::Move($temporary, $StatePath) }
    }
    finally {
        if ($null -ne $stream) { $stream.Dispose() }
        if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) }
    }
}

function New-Notice([string]$Code, [string]$Message) {
    return [ordered]@{ code = $Code; message = $Message }
}

function Stop-Collection([string]$Code) {
    # Only fixed host-defined codes are exposed by New-Pending's error handler.
    throw ('AGENTGUARD:' + $Code)
}

function Get-Events([string]$Channel, [string]$XPath = '*', [int]$Limit = 1, [bool]$Oldest = $false) {
    try {
        $arguments = @{ LogName = $Channel; FilterXPath = $XPath; MaxEvents = $Limit; ErrorAction = 'Stop' }
        if ($Oldest) { $arguments['Oldest'] = $true }
        return @(Get-WinEvent @arguments)
    }
    catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return @() }
        throw
    }
}

function Get-TimeKey($Record) {
    if ($null -eq $Record.TimeCreated -or $null -eq $Record.RecordId -or [long]$Record.RecordId -le 0) {
        Stop-Collection 'event_identity_missing'
    }
    return 'ticks:' + $Record.TimeCreated.ToUniversalTime().Ticks.ToString([Globalization.CultureInfo]::InvariantCulture)
}

function Get-Bookmark($Record) {
    if ($null -eq $Record) { return @{ record_id = [long]0; time_key = '' } }
    return @{ record_id = [long]$Record.RecordId; time_key = (Get-TimeKey $Record) }
}

function Convert-Event($Record) {
    $null = Get-TimeKey $Record
    $document = New-Object Xml.XmlDocument
    $document.XmlResolver = $null
    $readerSettings = New-Object Xml.XmlReaderSettings
    $readerSettings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
    $readerSettings.XmlResolver = $null
    $textReader = New-Object IO.StringReader($Record.ToXml())
    $reader = [Xml.XmlReader]::Create($textReader, $readerSettings)
    try { $document.Load($reader) }
    finally { $reader.Dispose(); $textReader.Dispose() }
    $data = [ordered]@{}
    $ordinal = 0
    foreach ($node in $document.SelectNodes("/*[local-name()='Event']/*[local-name()='EventData']/*[local-name()='Data']")) {
        $name = $node.GetAttribute('Name')
        if (-not $name) { $name = 'Data_' + $ordinal }
        if ($data.Contains($name)) { Stop-Collection 'ambiguous_event_fields' }
        $data[$name] = [string]$node.InnerText
        $ordinal++
    }
    foreach ($node in $document.SelectNodes("/*[local-name()='Event']/*[local-name()='UserData']//*[not(*)]")) {
        $name = [string]$node.LocalName
        if ($data.Contains($name)) { Stop-Collection 'ambiguous_event_fields' }
        $data[$name] = [string]$node.InnerText
    }
    return [ordered]@{
        EventID = [int]$Record.Id
        Provider_Name = [string]$Record.ProviderName
        Channel = [string]$Record.LogName
        Computer = [string]$Record.MachineName
        TimeCreated = $Record.TimeCreated.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", [Globalization.CultureInfo]::InvariantCulture)
        EventRecordID = [long]$Record.RecordId
        EventData = $data
    }
}

function Get-ChannelBatch([string]$Channel, $Bookmark, [int]$ByteBudget) {
    $handles = New-Object 'Collections.Generic.List[object]'
    $notices = New-Object 'Collections.Generic.List[object]'
    $events = New-Object 'Collections.Generic.List[object]'
    try {
        $metadata = Get-WinEvent -ListLog $Channel -ErrorAction Stop
        $handles.Add($metadata)
        if (-not $metadata.IsEnabled) { Stop-Collection 'channel_disabled' }
        $latestRecords = @(Get-Events $Channel)
        $latest = $null
        if ($latestRecords.Count) { $latest = $latestRecords[0]; $handles.Add($latest) }
        if ($null -eq $Bookmark -and $StartPosition -eq 'end') {
            $notices.Add((New-Notice 'start_at_end' "${Channel}: captured current end; existing history was intentionally not backfilled."))
            return @{ events = @(); notices = @($notices.ToArray()); bookmark = (Get-Bookmark $latest) }
        }
        if ($null -eq $Bookmark) {
            $Bookmark = @{ record_id = [long]0; time_key = '' }
            $notices.Add((New-Notice 'start_at_beginning' "${Channel}: reading currently retained history; older deleted history is unavailable."))
        }
        if (-not $Bookmark.ContainsKey('record_id') -or -not $Bookmark.ContainsKey('time_key') -or [long]$Bookmark.record_id -lt 0) {
            Stop-Collection 'invalid_bookmark'
        }
        $after = [long]$Bookmark.record_id
        $next = Copy-State $Bookmark
        if ($null -eq $latest) {
            if ($after -gt 0) { $notices.Add((New-Notice 'channel_cleared' "${Channel}: previously nonempty channel is now empty; a coverage gap is possible.")) }
            return @{ events = @(); notices = @($notices.ToArray()); bookmark = (Get-Bookmark $null) }
        }
        $latestBookmark = Get-Bookmark $latest
        $oldestRecords = @(Get-Events $Channel '*' 1 $true)
        if (-not $oldestRecords.Count) { Stop-Collection 'channel_changed' }
        $oldest = $oldestRecords[0]
        $handles.Add($oldest)
        if ([long]$latest.RecordId -lt $after) {
            $notices.Add((New-Notice 'record_id_reset' "${Channel}: latest record ID moved backwards; rereading retained history, with possible gaps or duplicates."))
            $after = 0
        }
        elseif ($after -gt 0) {
            $priorRecords = @(Get-Events $Channel ("*[System[EventRecordID = {0}]]" -f $after))
            if ($priorRecords.Count) {
                $prior = $priorRecords[0]
                $handles.Add($prior)
                if ((Get-TimeKey $prior) -ne [string]$Bookmark.time_key) {
                    $notices.Add((New-Notice 'record_id_reused' "${Channel}: bookmarked ID has a different creation time; rereading retained history."))
                    $after = 0
                }
            }
            elseif ([long]$oldest.RecordId -gt $after) {
                $notices.Add((New-Notice 'bookmark_expired' "${Channel}: bookmarked record has left retained history; continuity cannot be fully verified."))
            }
            else {
                $notices.Add((New-Notice 'bookmark_missing' "${Channel}: bookmarked record is missing inside current bounds; rereading retained history."))
                $after = 0
            }
        }
        if ([long]$oldest.RecordId -gt ($after + 1)) {
            $notices.Add((New-Notice 'retention_gap' "${Channel}: the earliest retained record is later than the next bookmarked ID; missing history cannot be recovered here."))
        }
        if ($after -eq 0) { $next = @{ record_id = [long]0; time_key = '' } }
        $xpath = "*[System[(EventRecordID > {0}) and (EventRecordID <= {1})]]" -f $after, [long]$latest.RecordId
        $records = @(Get-Events $Channel $xpath 200 $true)
        foreach ($record in $records) { $handles.Add($record) }
        $usedBytes = 0
        foreach ($record in $records) {
            $projected = Convert-Event $record
            $serialized = ConvertTo-Json -InputObject $projected -Depth 8 -Compress
            $size = $Utf8.GetByteCount($serialized) + 1
            if ($serialized.Length -gt $MaxEventCharacters -or $size -gt ($MaxRetainedBytes - 16384)) { Stop-Collection 'event_too_large' }
            if (($usedBytes + $size) -gt $ByteBudget) {
                $notices.Add((New-Notice 'body_budget' "${Channel}: this request reached its byte budget; remaining complete events stay behind the bookmark."))
                break
            }
            $events.Add($projected)
            $usedBytes += $size
            $next = Get-Bookmark $record
        }
        # Reject this channel's candidate batch if the original upper-bound
        # event vanished or its ID was reused while the query was in progress.
        $checkRecords = @(Get-Events $Channel ("*[System[EventRecordID = {0}]]" -f [long]$latestBookmark.record_id))
        if (-not $checkRecords.Count) { Stop-Collection 'channel_changed' }
        $check = $checkRecords[0]
        $handles.Add($check)
        if ((Get-TimeKey $check) -ne $latestBookmark.time_key) { Stop-Collection 'channel_changed' }
        Write-Host ("{0}: readable; selected {1} event(s)." -f $Channel, $events.Count)
        return @{ events = @($events.ToArray()); notices = @($notices.ToArray()); bookmark = $next }
    }
    finally { foreach ($handle in $handles) { $handle.Dispose() } }
}

function New-Pending($State) {
    $events = New-Object 'Collections.Generic.List[object]'
    $notices = New-Object 'Collections.Generic.List[object]'
    $next = Copy-State $State.bookmarks
    # The receiver retains 512 KiB of raw events. Stay below that separate
    # limit so a valid <=1 MiB HTTP body never becomes an unacknowledgeable
    # pending batch. UTF-16 Length is conservative for Python's codepoint limit.
    $available = [Math]::Min($MaxBodyBytes, $MaxRetainedBytes) - 16384
    # Rotate channel priority so a busy Security channel cannot permanently
    # consume the entire body budget before Sysmon is considered.
    for ($index = 0; $index -lt $Channels.Count; $index++) {
        $channel = $Channels[([int]$State.round + $index) % $Channels.Count]
        $bookmark = $null
        if ($State.bookmarks.ContainsKey($channel)) { $bookmark = $State.bookmarks[$channel] }
        try {
            $batch = Get-ChannelBatch $channel $bookmark $available
            $script:ChannelHealth[$channel].status = 'ok'
            $script:ChannelHealth[$channel].last_read_utc = [DateTime]::UtcNow.ToString('o')
            $script:ChannelHealth[$channel].last_error = '' 
            foreach ($event in $batch.events) {
                $events.Add($event)
                $available -= $Utf8.GetByteCount((ConvertTo-Json -InputObject $event -Depth 8 -Compress)) + 1
            }
            foreach ($notice in $batch.notices) { $notices.Add($notice) }
            $next[$channel] = $batch.bookmark
        }
        catch {
            # No raw event, header, token, or exception message is printed.
            $category = 'channel_read_error'
            if ($_.FullyQualifiedErrorId -like 'NoMatchingLogsFound*') { $category = 'channel_not_installed' }
            elseif ($_.CategoryInfo.Category -in @('PermissionDenied', 'SecurityError') -or $_.Exception -is [UnauthorizedAccessException]) { $category = 'channel_access_denied' }
            elseif ($_.Exception.Message -match '^AGENTGUARD:([a-z_]+)$') { $category = $Matches[1] }
            $messages = @{
                channel_not_installed = 'Channel is not installed; Sysmon is not installed automatically.'
                channel_access_denied = 'Access denied; grant read access explicitly if appropriate.'
                channel_disabled = 'Channel is disabled; collection does not enable auditing.'
                event_too_large = 'One complete event exceeds 65536 characters or the event-buffer budget; no truncation or skip was performed. Manual handling is required.'
                ambiguous_event_fields = 'Duplicate EventData/UserData field names; evidence was not overwritten.'
                event_identity_missing = 'Event record ID or original creation time is unavailable.'
                invalid_bookmark = 'Stored channel bookmark is invalid; repair or select a new state file explicitly.'
                channel_changed = 'Channel changed during collection; retrying without advancing this bookmark.'
                channel_read_error = 'Channel read or projection failed; inspect channel availability and permissions locally.'
            }
            if (-not $messages.ContainsKey($category)) { $category = 'channel_read_error' }
            $channelCode = 'error'
            if ($category -eq 'channel_not_installed') { $channelCode = 'missing' }
            elseif ($category -eq 'channel_access_denied') { $channelCode = 'access_denied' }
            elseif ($category -eq 'channel_disabled') { $channelCode = 'disabled' }
            $script:ChannelHealth[$channel].status = $channelCode
            $script:ChannelHealth[$channel].last_error = $category
            $script:ChannelHealth[$channel].last_read_utc = [DateTime]::UtcNow.ToString('o')
            $safeMessage = "{0}: {1} Bookmark unchanged." -f $channel, $messages[$category]
            Write-Warning $safeMessage
            $notices.Add((New-Notice $category $safeMessage))
        }
    }
    if ($events.Count -gt 500) { throw 'Internal total event bound exceeded.' }
    if ($events.Count -eq 0 -and $notices.Count -eq 0) { return $null }
    $draft = [ordered]@{ events = @($events.ToArray()); notices = @($notices.ToArray()) }
    $seed = $Utf8.GetBytes((ConvertTo-Json -InputObject $draft -Depth 12 -Compress))
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $batchId = [BitConverter]::ToString($sha.ComputeHash($seed)).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
    $payload = [ordered]@{ batch_id = $batchId; events = $draft.events; notices = $draft.notices }
    $body = ConvertTo-Json -InputObject $payload -Depth 12 -Compress
    if ($Utf8.GetByteCount($body) -gt $MaxBodyBytes) { throw 'Complete request exceeds 1 MiB; no events or bookmarks were committed.' }
    return @{ body_json = $body; batch_id = $batchId; next_bookmarks = $next; next_round = (([int]$State.round + 1) % $Channels.Count) }
}

function Send-Pending($State, [string]$BearerToken) {
    $pending = $State.pending
    $bytes = $Utf8.GetBytes([string]$pending.body_json)
    if ($bytes.Length -gt $MaxBodyBytes) { throw 'Persisted pending body exceeds 1 MiB.' }
    try {
        $response = Invoke-RestMethod -Uri $Endpoint.AbsoluteUri -Method Post -Body $bytes `
            -ContentType 'application/json; charset=utf-8' -Headers @{ Authorization = ('Bearer ' + $BearerToken) } `
            -MaximumRedirection 0 -TimeoutSec 30 -ErrorAction Stop
        if ($response.accepted -isnot [bool] -or $response.accepted -ne $true) { throw 'Ingest was not acknowledged.' }
    }
    catch { throw 'Delivery or acknowledgement failed; the same persisted pending batch will be retried.' }
    $committed = Copy-State $State
    $committed.bookmarks = $pending.next_bookmarks
    $committed.round = $pending.next_round
    $committed.pending = $null
    $now = [DateTime]::UtcNow.ToString('o')
    $health = Copy-State $script:ChannelHealth
    $payload = ConvertFrom-Json -InputObject ([string]$pending.body_json)
    foreach ($event in $payload.events) {
        if ($event.PSObject.Properties.Name -contains 'Channel' -and $health.ContainsKey([string]$event.Channel)) {
            $entry = $health[[string]$event.Channel]
            $entry.accepted_events = [long]$entry.accepted_events + 1
            $entry.last_accepted_utc = $now
            $entry.last_record_id = [long]$event.EventRecordID
        }
    }
    $committed.telemetry = @{channels=$health;last_delivery_utc=$now}
    Save-State $committed
    $script:ChannelHealth = $health
    $script:LastDelivery = $now
    Write-Host ("Acknowledged batch {0}; channel bookmarks committed." -f $pending.batch_id)
    return $committed
}

function Save-CollectorJson([string]$Path, $Value) {
    Assert-StatePath $Path
    $bytes = $Utf8.GetBytes((ConvertTo-Json -InputObject $Value -Depth 16 -Compress))
    if ($bytes.Length -gt 65536) { throw 'Collector diagnostics exceed 64 KiB.' }
    $temporary = Join-Path ([IO.Path]::GetDirectoryName($Path)) ([IO.Path]::GetRandomFileName())
    try {
        $stream = New-Object IO.FileStream($temporary,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try { $stream.Write($bytes,0,$bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
        if ([IO.File]::Exists($Path)) { [IO.File]::Replace($temporary,$Path,[NullString]::Value) } else { [IO.File]::Move($temporary,$Path) }
    } finally { if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) } }
}

function Get-CollectorHealth($State) {
    $pendingCount = 0
    $pendingId = ''
    if ($null -ne $State.pending) {
        $body = ConvertFrom-Json -InputObject ([string]$State.pending.body_json)
        $pendingCount = @($body.events).Count
        $pendingId = [string]$State.pending.batch_id
    }
    $condition = 'ok'
    foreach ($channel in $script:ChannelHealth.Keys) { if ($script:ChannelHealth[$channel].status -ne 'ok') { $condition = 'degraded' } }
    if ($pendingCount -gt 0) { $condition = 'degraded' }
    return @{collector_version='0.13.0';host=[Environment]::MachineName;os=[Environment]::OSVersion.VersionString;channels=(Copy-State $script:ChannelHealth);last_delivery_utc=$script:LastDelivery;pending_events=$pendingCount;pending_batch_id=$pendingId;status=$condition;error_code=$(if ($pendingCount -gt 0) {'delivery_pending'} else {''})}
}

function Publish-CollectorHealth($State, [string]$BearerToken) {
    $health = Get-CollectorHealth $State
    if ($null -ne $HeartbeatEndpoint) {
        if ($null -eq $script:Heartbeat.pending) {
            if ([long]$script:Heartbeat.sequence -ge 9007199254740991) { throw 'Heartbeat sequence limit reached.' }
            $next = Copy-State $script:Heartbeat
            $next.sequence = [long]$next.sequence + 1
            $payload = Copy-State $health
            $payload.collector_id = $next.collector_id
            $payload.sequence = $next.sequence
            $next.pending = ConvertTo-Json -InputObject $payload -Depth 12 -Compress
            Save-CollectorJson $script:HeartbeatPath $next
            $script:Heartbeat = $next
        }
        try {
            $bytes = $Utf8.GetBytes([string]$script:Heartbeat.pending)
            $response = Invoke-RestMethod -Uri $HeartbeatEndpoint.AbsoluteUri -Method Post -Body $bytes `
                -ContentType 'application/json; charset=utf-8' -Headers @{Authorization=('Bearer ' + $BearerToken)} `
                -MaximumRedirection 0 -TimeoutSec 10 -ErrorAction Stop
            if ($response.accepted -isnot [bool] -or $response.accepted -ne $true) { throw 'Heartbeat was not acknowledged.' }
            $next = Copy-State $script:Heartbeat
            $next.pending = $null
            Save-CollectorJson $script:HeartbeatPath $next
            $script:Heartbeat = $next
            $script:HeartbeatAcknowledged = [DateTime]::UtcNow.ToString('o')
            $script:HeartbeatError = ''
        } catch { $script:HeartbeatError = 'heartbeat_delivery_failed' }
    }
    if ($StatusPath) {
        $health.updated_utc = [DateTime]::UtcNow.ToString('o')
        $health.heartbeat_acknowledged_utc = $script:HeartbeatAcknowledged
        $health.heartbeat_error = $script:HeartbeatError
        Save-CollectorJson $StatusPath $health
    }
}

function Read-ProtectedToken([string]$Path) {
    Assert-StatePath $Path
    if ((Get-Item -LiteralPath $Path).Length -gt 16384) { throw 'Protected token exceeds 16 KiB.' }
    Add-Type -AssemblyName System.Security
    $encrypted = [IO.File]::ReadAllBytes($Path)
    $clear = $null
    try {
        $clear = [Security.Cryptography.ProtectedData]::Unprotect($encrypted,$null,[Security.Cryptography.DataProtectionScope]::LocalMachine)
        return $Utf8.GetString($clear)
    } finally {
        [Array]::Clear($encrypted,0,$encrypted.Length)
        if ($null -ne $clear) { [Array]::Clear($clear,0,$clear.Length) }
    }
}

# Entry point is isolated for parsing/mocked tests; no command is built from
# event text, and Get-WinEvent is the only source of collected records.
Assert-Endpoint $Endpoint
if ($null -ne $HeartbeatEndpoint -and $HeartbeatEndpoint.AbsoluteUri -ne ($Endpoint.AbsoluteUri -replace '/ingest$', '/heartbeat')) { throw 'Heartbeat must use the same endpoint origin and source ID.' }
if ($StatusPath) { Assert-StatePath $StatusPath; $StatusPath = [IO.Path]::GetFullPath($StatusPath) }
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Run this collector on Windows; no Windows channel test is implied on other platforms.' }
# Older Windows PowerShell/.NET installations otherwise default to TLS 1.0.
# This affects only this collector process and preserves certificate validation.
if ($PSVersionTable.PSVersion.Major -le 5) { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 }
if ($Channels.Count -lt 1 -or $Channels.Count -ne @($Channels | Select-Object -Unique).Count) { throw 'Choose one or two distinct supported channels.' }
Assert-StatePath $StatePath
$StatePath = [IO.Path]::GetFullPath($StatePath)
$null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($StatePath))
Assert-StatePath $StatePath
Assert-StatePath ($StatePath + '.lock')
$lock = $null
$token = $null
try {
    $lock = New-Object IO.FileStream(($StatePath + '.lock'), [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    $state = @{ schema_version = 1; endpoint = $Endpoint.AbsoluteUri; bookmarks = @{}; pending = $null; round = 0 }
    if ([IO.File]::Exists($StatePath)) {
        if ((Get-Item -LiteralPath $StatePath).Length -gt 8388608) { throw 'Existing state exceeds 8 MiB.' }
        $state = ConvertTo-Map (ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($StatePath, $Utf8)))
        if ($state.schema_version -ne 1 -or $state.endpoint -ne $Endpoint.AbsoluteUri -or $state.bookmarks -isnot [Collections.IDictionary]) {
            throw 'State schema or endpoint mismatch; choose a separate state path for each source endpoint.'
        }
    }
    if ($state.ContainsKey('telemetry')) {
        foreach ($channel in $Channels) {
            if ($state.telemetry.channels.ContainsKey($channel)) {
                $entry = $state.telemetry.channels[$channel]
                # Only accepted counters are restored. Read status is checked afresh.
                $script:ChannelHealth[$channel].accepted_events = [long]$entry.accepted_events
                $script:ChannelHealth[$channel].last_accepted_utc = $entry.last_accepted_utc
                $script:ChannelHealth[$channel].last_record_id = [long]$entry.last_record_id
            }
        }
        $script:LastDelivery = $state.telemetry.last_delivery_utc
    }
    if ($null -ne $HeartbeatEndpoint) {
        $script:HeartbeatPath = $StatePath + '.heartbeat.json'
        Assert-StatePath $script:HeartbeatPath
        $script:Heartbeat = @{collector_id=[Guid]::NewGuid().ToString('N');sequence=[long]0;pending=$null}
        if ([IO.File]::Exists($script:HeartbeatPath)) {
            if ((Get-Item -LiteralPath $script:HeartbeatPath).Length -gt 65536) { throw 'Heartbeat state exceeds 64 KiB.' }
            $script:Heartbeat = ConvertTo-Map (ConvertFrom-Json ([IO.File]::ReadAllText($script:HeartbeatPath,$Utf8)))
            if ($script:Heartbeat.collector_id -notmatch '^[a-f0-9]{32}$' -or [long]$script:Heartbeat.sequence -lt 0 -or [long]$script:Heartbeat.sequence -gt 9007199254740991) { throw 'Invalid persistent heartbeat identity or sequence.' }
        }
    }
    if ($TokenFile) { $token = Read-ProtectedToken $TokenFile }
    else { $token = [Environment]::GetEnvironmentVariable('AGENTGUARD_INGEST_TOKEN', 'Process') }
    if (-not $token -and -not $TokenFile) {
        $secure = Read-Host 'Source ingest token (not saved)' -AsSecureString
        $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
        try { $token = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer) }
        finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer); $secure.Dispose() }
    }
    if (-not $token -or $token -match '[\r\n]') { throw 'A nonempty single-line source ingest token is required.' }
    do {
        if ($null -eq $state.pending) {
            $pending = New-Pending $state
            if ($null -ne $pending) {
                $state.pending = $pending
                # This durable write precedes every first delivery attempt.
                # Failure here exits; an unpersisted in-memory outbox is not sent.
                Save-State $state
            }
        }
        if ($null -ne $state.pending) {
            try { $state = Send-Pending $state $token }
            catch {
                Write-Warning 'Delivery or local commit failed. Outbox retained; no new events will be read until it is acknowledged.'
                if ($Once) { throw 'One-shot collection did not finish; rerun with the same StatePath to retry.' }
            }
        }
        if ($StatusPath -or $null -ne $HeartbeatEndpoint) {
            try { Publish-CollectorHealth $state $token }
            catch { Write-Warning 'Local diagnostic heartbeat could not be saved; event outbox remains unchanged.' }
        }
        if (-not $Once) { Start-Sleep -Seconds $PollSeconds }
    } while (-not $Once)
}
finally {
    $token = $null
    if ($null -ne $lock) { $lock.Dispose() }
}
