<#
.SYNOPSIS
    HostnameForensics v0.1.2 - Determine how, when, and by what/whom this
    Windows PC's hostname was changed.

.DESCRIPTION
    Read-only forensic sweep across every independent evidence source Windows
    keeps about computer renames:

      1. Current identity snapshot (live name, registry names, pending rename)
      2. Registry key last-write timestamps (ComputerName / ActiveComputerName /
         Tcpip Hostname) via RegQueryInfoKey
      3. Event logs:
           - System   6011  (NetBT: "name changed from X to Y")  <- the smoking gun
           - System   1074  (who/what initiated the reboot that applied it)
           - Security 4781  (computer ACCOUNT rename, domain)
           - Security 4688  (process creation near the change: Settings app,
                             System Properties, netdom, wmic, PowerShell...)
           - Security 4624  (interactive logons active around the change)
           - MDM / Intune (DeviceManagement-Enterprise-Diagnostics-Provider)
           - Provisioning packages (Provisioning-Diagnostics-Provider)
      4. On-disk logs: C:\Windows\debug\NetSetup.LOG, C:\Windows\Panther
         (unattend.xml ComputerName, sysprep/OOBE), setupact.log
      5. Correlated timeline + plain-English assessment of HOW it was changed

    Also collects raw evidence (exported .evtx logs, NetSetup.LOG, Panther
    files, .reg exports) into an Evidence folder and zips the whole run so it
    can be copied elsewhere for independent review.

    Makes NO changes to the system other than writing its own output folder.

.PARAMETER OutputDir
    Where to write reports + evidence. Default: Desktop\HostnameForensics_<PC>_<timestamp>
    (the zip is written alongside it, i.e. straight onto the Desktop)

.PARAMETER DaysBack
    How far back to search event logs. Default 730 (renames are rare; logs roll).

.PARAMETER NoZip
    Skip the evidence zip (reports are still written).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Invoke-HostnameForensics.ps1
    Run from an ELEVATED prompt for full results (Security log needs admin).

.NOTES
    Version : 0.1.2
    Requires: Windows 10/11, PowerShell 5.1+ (7.x fine). Admin strongly
              recommended: without it the Security log, NetSetup.LOG and the
              .evtx exports are unavailable.
#>
[CmdletBinding()]
param(
    [string]$OutputDir,
    [int]$DaysBack = 730,
    [switch]$NoZip
)

$Script:Version = '0.1.2'
$ErrorActionPreference = 'Continue'
$since = (Get-Date).AddDays(-$DaysBack)

# ---------------------------------------------------------------- output setup
$stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
if (-not $OutputDir) {
    # Default to the user's Desktop - NOT the current directory. Elevated
    # right-click runs start in C:\Windows\System32 and the output/zip would
    # otherwise land there. GetFolderPath honors OneDrive-redirected Desktops.
    $desktop = [Environment]::GetFolderPath('Desktop')
    if (-not $desktop -or -not (Test-Path $desktop)) { $desktop = Join-Path $env:USERPROFILE 'Desktop' }
    $OutputDir = Join-Path $desktop "HostnameForensics_${env:COMPUTERNAME}_$stamp"
}
$evidenceDir = Join-Path $OutputDir 'Evidence'
New-Item -ItemType Directory -Force -Path $OutputDir, $evidenceDir | Out-Null

$txtReport  = Join-Path $OutputDir 'HostnameForensics-Report.txt'
$jsonReport = Join-Path $OutputDir 'HostnameForensics-Report.json'
$htmlReport = Join-Path $OutputDir 'HostnameForensics-Report.html'

$Script:Lines = [System.Collections.Generic.List[string]]::new()
function Say {
    param([string]$Text = '', [string]$Color = 'Gray')
    Write-Host $Text -ForegroundColor $Color
    $Script:Lines.Add($Text)
}
function Section { param([string]$Title)
    Say ''; Say ('=' * 78) 'DarkCyan'; Say "  $Title" 'Cyan'; Say ('=' * 78) 'DarkCyan'
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
           ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# Master result object -> JSON
$R = [ordered]@{
    Tool          = "HostnameForensics v$Script:Version"
    GeneratedUtc  = (Get-Date).ToUniversalTime().ToString('o')
    RunAsAdmin    = $isAdmin
    DaysSearched  = $DaysBack
    Identity      = $null
    Registry      = @()
    RenameEvents  = @()
    AccountRename = @()
    Reboots       = @()
    ProcessClues  = @()
    LogonsNearby  = @()
    MdmEvents     = @()
    ProvEvents    = @()
    NetSetupLog   = @()
    PantherClues  = @()
    Timeline      = @()
    Assessment    = @()
    EvidenceFiles = @()
    Warnings      = @()
}
function Warn2 { param([string]$m) $R.Warnings += $m; Say "  [!] $m" 'Yellow' }

Say ''
Say "HostnameForensics v$Script:Version  -  $(Get-Date)" 'White'
Say "Machine : $env:COMPUTERNAME   User: $env:USERDOMAIN\$env:USERNAME   Admin: $isAdmin"
Say "Window  : last $DaysBack days (since $($since.ToString('yyyy-MM-dd')))"
Say "Output  : $OutputDir"
if (-not $isAdmin) { Warn2 'NOT elevated - Security log, NetSetup.LOG and .evtx exports will be unavailable. Re-run as Administrator for full evidence.' }

# ============================================================ 1. IDENTITY NOW
Section '1. CURRENT IDENTITY'
$cnKey  = 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName'
$acnKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName'
$tcpKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'

$cs = Get-CimInstance Win32_ComputerSystem
$id = [ordered]@{
    LiveName          = $env:COMPUTERNAME
    RegComputerName   = (Get-ItemProperty $cnKey  -ErrorAction SilentlyContinue).ComputerName
    RegActiveName     = (Get-ItemProperty $acnKey -ErrorAction SilentlyContinue).ComputerName
    TcpipHostname     = (Get-ItemProperty $tcpKey -ErrorAction SilentlyContinue).Hostname
    TcpipNVHostname   = (Get-ItemProperty $tcpKey -ErrorAction SilentlyContinue).'NV Hostname'
    DnsName           = $cs.DNSHostName
    Domain            = $cs.Domain
    PartOfDomain      = $cs.PartOfDomain
    PendingRename     = $false
    OsInstallDate     = (Get-CimInstance Win32_OperatingSystem).InstallDate
}
$id.PendingRename = ($id.RegComputerName -and $id.RegActiveName -and ($id.RegComputerName -ne $id.RegActiveName))
$R.Identity = $id

Say ("  Live hostname            : {0}" -f $id.LiveName) 'White'
Say ("  Registry ComputerName    : {0}   (takes effect after reboot)" -f $id.RegComputerName)
Say ("  Registry ActiveName      : {0}   (name this boot)" -f $id.RegActiveName)
Say ("  Tcpip Hostname / NV      : {0} / {1}" -f $id.TcpipHostname, $id.TcpipNVHostname)
Say ("  Domain / workgroup       : {0}  (domain-joined: {1})" -f $id.Domain, $id.PartOfDomain)
Say ("  OS installed             : {0}" -f $id.OsInstallDate)
if ($id.PendingRename) {
    Say "  >>> PENDING RENAME: '$($id.RegActiveName)' -> '$($id.RegComputerName)' will apply at next reboot <<<" 'Red'
} else {
    Say '  No pending (un-rebooted) rename.' 'Green'
}

# ============================================ 2. REGISTRY KEY WRITE TIMESTAMPS
Section '2. REGISTRY KEY LAST-WRITE TIMES (when the name keys were touched)'
if (-not ('HostnameForensics.RegLwt' -as [type])) {
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace HostnameForensics {
  public static class RegLwt {
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode)]
    public static extern int RegOpenKeyEx(UIntPtr hKey, string subKey, int opts, int sam, out UIntPtr hk);
    [DllImport("advapi32.dll")]
    public static extern int RegQueryInfoKey(UIntPtr hk, IntPtr a, IntPtr b, IntPtr c, IntPtr d, IntPtr e,
      IntPtr f, IntPtr g, IntPtr h, IntPtr i, IntPtr j, out long lastWrite);
    [DllImport("advapi32.dll")]
    public static extern int RegCloseKey(UIntPtr hk);
  }
}
'@ }
function Get-RegKeyLastWrite {
    param([string]$SubKey)
    $HKLM = [UIntPtr]::new(0x80000002L); $hk = [UIntPtr]::Zero
    if ([HostnameForensics.RegLwt]::RegOpenKeyEx($HKLM, $SubKey, 0, 0x20019, [ref]$hk) -ne 0) { return $null }
    try {
        $ft = 0L
        if ([HostnameForensics.RegLwt]::RegQueryInfoKey($hk,0,0,0,0,0,0,0,0,0,0,[ref]$ft) -eq 0) {
            return [DateTime]::FromFileTime($ft)
        }
    } finally { [void][HostnameForensics.RegLwt]::RegCloseKey($hk) }
    return $null
}
$regTargets = @(
    @{ Name='ComputerName (persistent)'; Sub='SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName' },
    @{ Name='ActiveComputerName (boot)'; Sub='SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName' },
    @{ Name='Tcpip\Parameters';          Sub='SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' }
)
foreach ($t in $regTargets) {
    $lwt = Get-RegKeyLastWrite $t.Sub
    $R.Registry += [ordered]@{ Key=$t.Name; Path="HKLM\$($t.Sub)"; LastWriteTime=$lwt }
    $lwtText = if ($lwt) { $lwt } else { 'unreadable' }
    Say ("  {0,-28} last written: {1}" -f $t.Name, $lwtText)
}
Say '  NOTE: ActiveComputerName is rewritten every boot; ComputerName only when' 'DarkGray'
Say '  the name is SET - its timestamp approximates when the rename command ran.' 'DarkGray'

# ================================================== 3. EVENT LOG - THE RENAME
Section '3. RENAME EVENTS (System 6011 - NetBT name change; the primary record)'
$renameEvents = @()
try {
    $renameEvents = Get-WinEvent -FilterHashtable @{ LogName='System'; Id=6011; StartTime=$since } -ErrorAction Stop
} catch { if ($_.Exception.Message -notmatch 'No events') { Warn2 "System 6011 query: $($_.Exception.Message)" } }
if ($renameEvents) {
    foreach ($e in $renameEvents) {
        $old,$new = $null,$null
        if ($e.Properties.Count -ge 2) { $old = $e.Properties[0].Value; $new = $e.Properties[1].Value }
        elseif ($e.Message -match 'from\s+(\S+?)\s+to\s+(\S+?)[\s.]') { $old=$Matches[1]; $new=$Matches[2] }
        $R.RenameEvents += [ordered]@{ Time=$e.TimeCreated; OldName=$old; NewName=$new; Message=$e.Message }
        Say ("  {0}  RENAMED  '{1}'  ->  '{2}'" -f $e.TimeCreated, $old, $new) 'Red'
    }
} else { Say "  No 6011 rename events in the last $DaysBack days (log may have rolled, or rename pre-dates window)." 'Green' }

# Security 4781 - computer ACCOUNT rename (domain-side)
try {
    $acct = Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4781; StartTime=$since } -ErrorAction Stop
    foreach ($e in $acct) {
        $R.AccountRename += [ordered]@{ Time=$e.TimeCreated; Message=($e.Message -split "`n")[0]; Detail=$e.Message }
        Say ("  {0}  Security 4781 account-rename: {1}" -f $e.TimeCreated, ($e.Message -split "`n")[0]) 'Magenta'
    }
    if (-not $acct) { Say '  No Security 4781 (domain account rename) events.' }
} catch {
    if ($_.Exception.Message -match 'No events') { Say '  No Security 4781 (domain account rename) events.' }
    else { Warn2 "Security log unreadable (needs admin): $($_.Exception.Message)" }
}

# Times to correlate everything else around
$anchorTimes = @($R.RenameEvents | ForEach-Object { [datetime]$_.Time })
if (-not $anchorTimes -and $R.Registry[0].LastWriteTime) { $anchorTimes = @([datetime]$R.Registry[0].LastWriteTime) }

# ==================================== 4. WHO / WHAT - correlation around change
Section '4. CORRELATION - who was on, what rebooted, what processes ran'
$win = New-TimeSpan -Minutes 45
$renameTools = 'SystemPropertiesComputerName|systemsettings\.exe|netdom|wmic|powershell|pwsh|sysprep|omadmclient|provtool|deviceenroller|mdmagent|WsmProvHost|sconfig'

foreach ($anchor in $anchorTimes) {
    Say ("  --- around rename at {0} ---" -f $anchor) 'White'
    $lo = $anchor - $win; $hi = $anchor + $win

    # Reboots (1074: includes initiating process + user)
    try {
        Get-WinEvent -FilterHashtable @{ LogName='System'; Id=1074; StartTime=$lo; EndTime=$hi } -ErrorAction Stop |
        ForEach-Object {
            $R.Reboots += [ordered]@{ Time=$_.TimeCreated; Message=($_.Message -replace '\s+',' ').Trim() }
            Say ("    {0}  REBOOT: {1}" -f $_.TimeCreated, (($_.Message -replace '\s+',' ').Substring(0,[Math]::Min(160,$_.Message.Length)))) 'Yellow'
        }
    } catch {}

    # Process creation 4688 (only if auditing enabled)
    try {
        Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4688; StartTime=$lo; EndTime=$hi } -ErrorAction Stop |
        Where-Object { $_.Message -match $renameTools } | ForEach-Object {
            $proc = if ($_.Message -match 'New Process Name:\s*(.+)') { $Matches[1].Trim() } else { '?' }
            $R.ProcessClues += [ordered]@{ Time=$_.TimeCreated; Process=$proc }
            Say ("    {0}  PROCESS: {1}" -f $_.TimeCreated, $proc) 'Magenta'
        }
    } catch {}

    # Interactive logons 4624 (types 2/10/11) - who was at the keyboard
    try {
        Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4624; StartTime=($anchor-(New-TimeSpan -Hours 12)); EndTime=$hi } -ErrorAction Stop |
        ForEach-Object {
            if ($_.Message -match 'Logon Type:\s*(2|10|11)\b' -and $_.Message -match 'Account Name:\s*(\S+)\s+Account Domain:\s*(\S+)') {
                [pscustomobject]@{ Time=$_.TimeCreated; User="$($Matches[2])\$($Matches[1])" }
            }
        } | Where-Object { $_.User -notmatch '\$$|^-\\|SYSTEM|LOCAL SERVICE|NETWORK SERVICE|DWM-|UMFD-' } |
        Group-Object User | ForEach-Object {
            $last = ($_.Group | Sort-Object Time)[-1]
            $R.LogonsNearby += [ordered]@{ User=$_.Name; LastLogonBefore=$last.Time; Anchor=$anchor }
            Say ("    logged on: {0}  (last interactive logon {1})" -f $_.Name, $last.Time)
        }
    } catch {}
}
if (-not $anchorTimes) { Say '  No rename event/registry anchor found - skipping correlation.' }
if (-not $isAdmin)     { Say '  (4688/4624 need admin + audit policy; results above may be empty for that reason)' 'DarkGray' }

# ============================================= 5. MDM / PROVISIONING CHANNELS
Section '5. MDM (Intune) & PROVISIONING PACKAGE EVIDENCE'
$mdmLog  = 'Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin'
$provLog = 'Microsoft-Windows-Provisioning-Diagnostics-Provider/Admin'
try {
    Get-WinEvent -FilterHashtable @{ LogName=$mdmLog; StartTime=$since } -ErrorAction Stop |
    Where-Object { $_.Message -match 'ComputerName|Accounts/Rename|DevDetail' -and $_.Message -match 'rename|ComputerName' } |
    Select-Object -First 25 | ForEach-Object {
        $R.MdmEvents += [ordered]@{ Time=$_.TimeCreated; Id=$_.Id; Message=(($_.Message -replace '\s+',' ').Substring(0,[Math]::Min(220,$_.Message.Length))) }
        Say ("  {0}  MDM {1}: {2}" -f $_.TimeCreated, $_.Id, $R.MdmEvents[-1].Message) 'Magenta'
    }
} catch {}
try {
    Get-WinEvent -FilterHashtable @{ LogName=$provLog; StartTime=$since } -ErrorAction Stop |
    Where-Object { $_.Message -match 'ComputerName|HostName' } | Select-Object -First 25 | ForEach-Object {
        $R.ProvEvents += [ordered]@{ Time=$_.TimeCreated; Id=$_.Id; Message=(($_.Message -replace '\s+',' ').Substring(0,[Math]::Min(220,$_.Message.Length))) }
        Say ("  {0}  PPKG {1}: {2}" -f $_.TimeCreated, $_.Id, $R.ProvEvents[-1].Message) 'Magenta'
    }
} catch {}
if (-not $R.MdmEvents -and -not $R.ProvEvents) { Say '  No MDM/provisioning rename traces.' 'Green' }

# =============================================== 6. ON-DISK LOGS (NetSetup etc)
Section '6. ON-DISK LOGS - NetSetup.LOG / Panther / unattend'
$netSetup = "$env:windir\debug\NetSetup.LOG"
if (Test-Path $netSetup) {
    try {
        $hits = Select-String -Path $netSetup -Pattern 'Rename|SetComputerName|NetpChangeMachineName|DoDomainJoin|machine name' -SimpleMatch:$false
        foreach ($h in ($hits | Select-Object -Last 40)) {
            $R.NetSetupLog += $h.Line.Trim()
            Say ("  NetSetup: {0}" -f $h.Line.Trim()) 'Yellow'
        }
        if (-not $hits) { Say '  NetSetup.LOG present, no rename/join lines.' 'Green' }
    } catch { Warn2 "NetSetup.LOG unreadable (needs admin): $($_.Exception.Message)" }
} else { Say '  NetSetup.LOG not present/visible.' }

$pantherFiles = @("$env:windir\Panther\unattend.xml") +
                (Get-ChildItem "$env:windir\Panther" -Filter '*.xml' -ErrorAction SilentlyContinue).FullName +
                (Get-ChildItem "$env:windir\Panther" -Filter 'setupact.log' -ErrorAction SilentlyContinue).FullName |
                Select-Object -Unique | Where-Object { $_ -and (Test-Path $_) }
foreach ($f in $pantherFiles) {
    try {
        $m = Select-String -Path $f -Pattern '<ComputerName>|ComputerName\s*=' -ErrorAction Stop | Select-Object -First 5
        foreach ($h in $m) {
            # An unattend/answer file DIRECTIVE (<ComputerName>) proves imaging set
            # the name; a setupact.log 'ComputerName=' line merely records the name
            # setup saw/migrated - very different evidentiary weight.
            $clueType = if ($f -match 'unattend' -and $h.Line -match '<ComputerName>') { 'AnswerFile' } else { 'SetupLog' }
            $R.PantherClues += [ordered]@{ File=$f; Type=$clueType; Line=$h.Line.Trim() }
            Say ("  [{0}] {1}: {2}" -f $clueType, (Split-Path $f -Leaf), $h.Line.Trim()) 'Yellow'
        }
    } catch {}
}
if (-not $R.PantherClues) { Say '  No ComputerName directives in Panther/unattend (not set by OOBE/sysprep answer file).' 'Green' }

# ============================================================== 7. TIMELINE
Section '7. UNIFIED TIMELINE'
$tl = [System.Collections.Generic.List[object]]::new()
foreach ($x in $R.RenameEvents)  { $tl.Add([pscustomobject]@{ Time=[datetime]$x.Time; What="HOSTNAME RENAMED  '$($x.OldName)' -> '$($x.NewName)'"; Src='System 6011' }) }
foreach ($x in $R.AccountRename) { $tl.Add([pscustomobject]@{ Time=[datetime]$x.Time; What=$x.Message; Src='Security 4781' }) }
foreach ($x in $R.Reboots)       { $tl.Add([pscustomobject]@{ Time=[datetime]$x.Time; What=($x.Message.Substring(0,[Math]::Min(140,$x.Message.Length))); Src='System 1074' }) }
foreach ($x in $R.ProcessClues)  { $tl.Add([pscustomobject]@{ Time=[datetime]$x.Time; What="process: $($x.Process)"; Src='Security 4688' }) }
foreach ($x in $R.MdmEvents)     { $tl.Add([pscustomobject]@{ Time=[datetime]$x.Time; What=$x.Message; Src='MDM' }) }
foreach ($x in $R.ProvEvents)    { $tl.Add([pscustomobject]@{ Time=[datetime]$x.Time; What=$x.Message; Src='PPKG' }) }
foreach ($k in $R.Registry | Where-Object { $_.Key -match 'persistent' -and $_.LastWriteTime }) {
    $tl.Add([pscustomobject]@{ Time=[datetime]$k.LastWriteTime; What='HKLM ComputerName key written (rename command executed near this time)'; Src='Registry LWT' })
}
$tl = $tl | Sort-Object Time
foreach ($t in $tl) { Say ("  {0:yyyy-MM-dd HH:mm:ss}  [{1,-13}] {2}" -f $t.Time, $t.Src, $t.What) }
if (-not $tl) { Say '  (no timeline entries)' }
$R.Timeline = @($tl | ForEach-Object { [ordered]@{ Time=$_.Time; Source=$_.Src; What=$_.What } })

# ============================================================== 8. ASSESSMENT
Section '8. ASSESSMENT - how was the name most likely changed?'
$verdict = [System.Collections.Generic.List[string]]::new()
if ($id.PendingRename) { $verdict.Add("A rename to '$($id.RegComputerName)' is STAGED and waiting for a reboot - the command that set it ran near the ComputerName key's last-write time above.") }
if ($R.RenameEvents)   { $verdict.Add("Confirmed rename(s) recorded by NetBT (System 6011) - see timeline for exact old->new names and times.") }
if ($R.ProcessClues | Where-Object Process -match 'systemsettings')                 { $verdict.Add('Settings app (Rename this PC) was running at change time -> MANUAL rename via Windows Settings.') }
if ($R.ProcessClues | Where-Object Process -match 'SystemPropertiesComputerName')  { $verdict.Add('Classic System Properties dialog ran at change time -> MANUAL rename via sysdm.cpl.') }
if ($R.ProcessClues | Where-Object Process -match 'netdom|wmic')                   { $verdict.Add('netdom/wmic ran at change time -> COMMAND-LINE rename.') }
if ($R.ProcessClues | Where-Object Process -match 'powershell|pwsh')               { $verdict.Add('PowerShell ran at change time -> possible Rename-Computer (script/remote).') }
if ($R.MdmEvents)      { $verdict.Add('MDM (Intune) activity references the computer name -> rename may have been pushed by MDM policy (Accounts CSP).') }
if ($R.ProvEvents)     { $verdict.Add('A provisioning package (PPKG) set/referenced ComputerName -> rename applied by provisioning.') }
if ($R.PantherClues | Where-Object Type -eq 'AnswerFile') { $verdict.Add('An unattend/answer file DIRECTIVE sets ComputerName -> name was set during OOBE/sysprep imaging, not by a user.') }
elseif ($R.PantherClues) { $verdict.Add('Windows setup/migration logs reference the computer name (an upgrade/reset saw and MIGRATED the existing name - it did not change it). Note: upgrades reset the event logs, so evidence older than the setupact.log dates was destroyed then.') }
if ($R.NetSetupLog | Where-Object { $_ -match 'Rename|DoDomainJoin' }) { $verdict.Add('NetSetup.LOG records rename/domain-join API activity (NetpChangeMachineName etc.) with timestamps - see section 6.') }
if ($R.AccountRename)  { $verdict.Add('Security 4781 shows the domain computer ACCOUNT was renamed - includes the account that performed it.') }
if (-not $verdict) {
    $verdict.Add("No rename evidence found in the last $DaysBack days. Either the name has not changed in that window, or the System log rolled over first. The registry ComputerName last-write time above is the best remaining approximation.")
}
$R.Assessment = @($verdict)
$i = 1; foreach ($v in $verdict) { Say ("  {0}. {1}" -f $i++, $v) 'White' }

# ===================================================== 9. EVIDENCE COLLECTION
Section '9. EVIDENCE COLLECTION (raw logs for offline review)'
function Collect { param([string]$Desc, [scriptblock]$Action)
    try { & $Action; Say "  [+] $Desc" 'Green' }
    catch { Warn2 "$Desc failed: $($_.Exception.Message)" }
}
# .evtx exports (wevtutil needs admin for Security; others usually fine)
$logsToExport = @(
    @{ Name='System';      File='System.evtx' },
    @{ Name='Application'; File='Application.evtx' },
    @{ Name='Security';    File='Security.evtx' },
    @{ Name=$mdmLog;       File='MDM-DeviceManagement.evtx' },
    @{ Name=$provLog;      File='Provisioning.evtx' }
)
foreach ($l in $logsToExport) {
    $dest = Join-Path $evidenceDir $l.File
    $out = & wevtutil.exe epl "$($l.Name)" "$dest" 2>&1
    if ($LASTEXITCODE -eq 0 -and (Test-Path $dest)) {
        $R.EvidenceFiles += $l.File
        Say ("  [+] exported {0}  ({1:N1} MB)" -f $l.File, ((Get-Item $dest).Length/1MB)) 'Green'
    } else { Warn2 "export $($l.Name) failed: $out" }
}
# On-disk logs
if (Test-Path $netSetup) {
    Collect 'NetSetup.LOG' { Copy-Item $netSetup (Join-Path $evidenceDir 'NetSetup.LOG') -ErrorAction Stop; $R.EvidenceFiles += 'NetSetup.LOG' }
} else { Say '  [-] NetSetup.LOG not present/visible (nothing to collect)' 'DarkGray' }
$pDir = Join-Path $evidenceDir 'Panther'; New-Item -ItemType Directory -Force $pDir | Out-Null
foreach ($f in $pantherFiles) { Copy-Item $f $pDir -ErrorAction SilentlyContinue }
$pCount = @(Get-ChildItem $pDir -ErrorAction SilentlyContinue).Count
if ($pCount -gt 0) { $R.EvidenceFiles += 'Panther\*'; Say "  [+] Panther files ($pCount collected)" 'Green' }
else { Remove-Item $pDir -Force -ErrorAction SilentlyContinue; Say '  [-] Panther: no readable files (nothing to collect)' 'DarkGray' }
# Registry exports
foreach ($t in @(
    @{ K='HKLM\SYSTEM\CurrentControlSet\Control\ComputerName'; F='Reg-ComputerName.reg' },
    @{ K='HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'; F='Reg-Tcpip-Parameters.reg' })) {
    $dest = Join-Path $evidenceDir $t.F
    & reg.exe export $t.K $dest /y *> $null
    if (Test-Path $dest) { $R.EvidenceFiles += $t.F; Say "  [+] $($t.F)" 'Green' } else { Warn2 "reg export $($t.K) failed" }
}

# ============================================================ 10. WRITE REPORTS
Section '10. REPORTS'
$Script:Lines | Set-Content -Path $txtReport -Encoding UTF8
$R | ConvertTo-Json -Depth 8 | Set-Content -Path $jsonReport -Encoding UTF8

# Dark HTML report
function HtmlEsc([string]$s) { if ($null -eq $s) { return '' } ($s -replace '&','&amp;' -replace '<','&lt;' -replace '>','&gt;') }
$tlRows = ($R.Timeline | ForEach-Object { "<tr><td>$(HtmlEsc $_.Time)</td><td class=src>$(HtmlEsc $_.Source)</td><td>$(HtmlEsc $_.What)</td></tr>" }) -join "`n"
$vList  = ($R.Assessment | ForEach-Object { "<li>$(HtmlEsc $_)</li>" }) -join "`n"
$warnL  = ($R.Warnings   | ForEach-Object { "<li>$(HtmlEsc $_)</li>" }) -join "`n"
@"
<!DOCTYPE html><html><head><meta charset="utf-8"><title>Hostname Forensics - $($id.LiveName)</title><style>
body{background:#1e1e2e;color:#cdd6f4;font-family:'Segoe UI',sans-serif;margin:2rem;max-width:1100px}
h1{color:#89b4fa}h2{color:#94e2d5;border-bottom:1px solid #313244;padding-bottom:.3rem;margin-top:2rem}
table{border-collapse:collapse;width:100%;font-size:.9rem}td,th{border:1px solid #313244;padding:.4rem .6rem;text-align:left}
th{background:#313244;color:#89b4fa}.src{color:#f9e2af;white-space:nowrap}tr:hover{background:#26263a}
.card{background:#181825;border:1px solid #313244;border-radius:10px;padding:1rem 1.4rem;margin:.8rem 0}
.k{color:#a6adc8}.v{color:#cdd6f4;font-weight:600}.warn{color:#f9e2af}.bad{color:#f38ba8;font-weight:700}
li{margin:.35rem 0}code{background:#313244;padding:.1rem .35rem;border-radius:4px}</style></head><body>
<h1>Hostname Forensics <span style="font-size:.5em;color:#6c7086">v$Script:Version &middot; $(Get-Date)</span></h1>
<div class=card>
<span class=k>Live name:</span> <span class=v>$(HtmlEsc $id.LiveName)</span> &nbsp;|&nbsp;
<span class=k>Registry name:</span> <span class=v>$(HtmlEsc $id.RegComputerName)</span> &nbsp;|&nbsp;
<span class=k>Domain:</span> <span class=v>$(HtmlEsc $id.Domain)</span> &nbsp;|&nbsp;
<span class=k>Pending rename:</span> <span class="$(if($id.PendingRename){'bad'}else{'v'})">$($id.PendingRename)</span> &nbsp;|&nbsp;
<span class=k>Run as admin:</span> <span class=v>$isAdmin</span>
</div>
<h2>Assessment</h2><ul>$vList</ul>
<h2>Timeline</h2><table><tr><th>Time</th><th>Source</th><th>Event</th></tr>$tlRows</table>
<h2>Warnings</h2><ul class=warn>$warnL</ul>
<p style="color:#6c7086">Full detail: <code>HostnameForensics-Report.txt</code> / <code>.json</code>. Raw logs: <code>Evidence\</code> + zip.</p>
</body></html>
"@ | Set-Content -Path $htmlReport -Encoding UTF8

Say "  [+] $txtReport" 'Green'
Say "  [+] $jsonReport" 'Green'
Say "  [+] $htmlReport" 'Green'

# ================================================================= 11. ZIP IT
if (-not $NoZip) {
    $zipPath = Join-Path (Split-Path $OutputDir -Parent) ("{0}.zip" -f (Split-Path $OutputDir -Leaf))
    try {
        if (Test-Path $zipPath) { Remove-Item $zipPath -Force }
        Compress-Archive -Path (Join-Path $OutputDir '*') -DestinationPath $zipPath -CompressionLevel Optimal
        Say '' ; Say ("  EVIDENCE ZIP: {0}  ({1:N1} MB)" -f $zipPath, ((Get-Item $zipPath).Length/1MB)) 'Cyan'
        Say '  Copy this single file for offline review.' 'Cyan'
    } catch { Warn2 "zip failed: $($_.Exception.Message)" }
}

Say ''
Say 'Done. Read-only run - nothing on the system was modified.' 'Green'

