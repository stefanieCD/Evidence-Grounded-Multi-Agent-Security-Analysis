#requires -Version 5.1
<# Optional, explicit NEW Sysmon installation using a local official executable.
No download, EULA auto-accept, audit-policy change, existing-config replacement,
or remote command. Native execution requires Windows-host validation.
Official source: https://learn.microsoft.com/sysinternals/downloads/sysmon
#>
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$SysmonPath, [string]$ConfigPath=(Join-Path $PSScriptRoot 'windows-sysmon-config.xml'))
. (Join-Path $PSScriptRoot 'windows-common.ps1')
Assert-WindowsAdministrator
$SysmonPath=[IO.Path]::GetFullPath($SysmonPath)
$ConfigPath=[IO.Path]::GetFullPath($ConfigPath)
Assert-DeploymentPath $SysmonPath
Assert-DeploymentPath $ConfigPath
if ([IO.Path]::GetFileName($SysmonPath) -notin @('Sysmon.exe','Sysmon64.exe','Sysmon64a.exe')) { throw 'Select the official Sysmon executable matching the Windows architecture.' }
$signature=Get-AuthenticodeSignature -LiteralPath $SysmonPath
if ($signature.Status -ne 'Valid' -or $null -eq $signature.SignerCertificate -or $signature.SignerCertificate.Subject -notmatch '(?:^|,\s*)O=Microsoft Corporation(?:,|$)') { throw 'Sysmon must have a valid Microsoft Corporation Authenticode signature.' }
$existing=@(Get-SysmonServices)
$channel=Get-ChannelPreflight @('Microsoft-Windows-Sysmon/Operational')
if ($existing.Count -gt 0 -or $channel['Microsoft-Windows-Sysmon/Operational'].status -ne 'missing') { throw 'Existing Sysmon installation or channel detected; its configuration is preserved. Review it manually instead of running this new-install helper.' }
if ((Get-Item -LiteralPath $ConfigPath).Length -gt 1048576) { throw 'Sysmon configuration exceeds 1 MiB.' }
$settings=New-Object Xml.XmlReaderSettings
$settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit
$settings.XmlResolver=$null
$reader=[Xml.XmlReader]::Create($ConfigPath,$settings)
try { $document=New-Object Xml.XmlDocument; $document.XmlResolver=$null; $document.Load($reader) } finally { $reader.Dispose() }
if ($document.DocumentElement.Name -ne 'Sysmon') { throw 'Invalid Sysmon XML configuration.' }
Write-Output 'Installing a new Sysmon instance with the selected local configuration. Review the Microsoft EULA in its native prompt; this script does not accept it automatically.'
& $SysmonPath -i $ConfigPath
if ($LASTEXITCODE -ne 0) { throw 'Sysmon installation did not complete. Check its native output locally.' }
$check=Get-ChannelPreflight @('Microsoft-Windows-Sysmon/Operational')
if (-not $check['Microsoft-Windows-Sysmon/Operational'].readable) { throw 'Sysmon channel is not readable after installation; collector deployment has not been started.' }
Write-Output 'Sysmon channel is readable. Run windows-install.ps1 to deploy the collector; no Security audit policy was changed.'
