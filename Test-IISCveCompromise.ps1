#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Prüft einen Windows-Host auf die drei aktuellen IIS-CVEs (Dezember 2026) und sucht nach Spuren einer Ausnutzung.

.DESCRIPTION
    Teil 1 - Verwundbarkeit / Patch-Stand:
      CVE-2026-142748  "NemesIIS"   ASP.NET / .NET Framework RCE (CVSS 9.8, aktiv ausgenutzt)
      CVE-2026-145705  "IIS2Bleed"  HTTP.sys Heap-Over-Read bei HTTP/2 und HTTP/3 Range-Requests (CVSS 7.5)
      CVE-2026-105519  IIS Path-Equivalence / Auth-Bypass (CVSS 8.1, Out-of-Band-Fix vom 10.12.2026, aktiv ausgenutzt)

    Teil 2 - Kompromittierungs-Check (Hunting nach öffentlich beschriebenen Indikatoren):
      w3wp.exe-Kindprozesse (Security 4688 / Sysmon 1), PowerShell-Script-Block-Logs, Webshells und Drop-Dateien,
      IIS-Logs (Traversal-/Cookieless-Muster, IIS2Bleed-Muster, bekannte IPs), Backdoor-Konten, Persistenz
      (Tasks, Run-Keys, Dienste), Netzwerkverbindungen, Named Pipes, Defender-Status.

    Das Skript ist rein lesend. Es ändert nichts am System. Berichte werden in -OutputPath abgelegt
    (nicht in ein Web-Root legen!).

    WICHTIG: Ein sauberes Ergebnis ist KEIN Beweis, dass der Host nicht kompromittiert ist. Ohne Prozess-Auditing
    (4688 mit Kommandozeile) oder Sysmon sind die wichtigsten Signale blind. Das Skript meldet diese Lücken.

.PARAMETER Days
    Rückblick-Zeitraum für Event-Logs, IIS-Logs und "kürzlich geänderte" Dateien. Standard 14.
    NemesIIS wurde ab dem 08.12.2026 ausgenutzt, 14 Tage reichen also; bei Verdacht auf früheres Zero-Day gern erhöhen.

.PARAMETER OutputPath
    Zielordner für Textbericht und JSON. Standard: .\IIS-CVE-Report

.PARAMETER HttpSysFixedVersion
    Optional: Mindest-Dateiversion von http.sys, die den Fix für CVE-2026-145705 enthält (aus dem MSRC-Eintrag).
    Ohne Angabe kann der HTTP.sys-Patch nur geschätzt werden.

.PARAMETER MaxEvents
    Obergrenze der ausgewerteten Events pro Log (neueste zuerst). Standard 100000.

.PARAMETER MaxSamples
    Anzahl Beispielzeilen pro Befund auf der Konsole. Der Report enthält alle. Standard 10.

.PARAMETER SkipLogScan
    IIS-Logs nicht durchsuchen (spart Zeit auf Hosts mit sehr großen Logs).

.PARAMETER SkipFileScan
    Dateisystem-Suche in Web-Roots nicht durchführen.

.EXAMPLE
    .\Test-IISCveCompromise.ps1

.EXAMPLE
    .\Test-IISCveCompromise.ps1 -Days 30 -OutputPath D:\Reports

.NOTES
    Version : 1.0.0 (Semantic Versioning)
    Exitcode: 0 = keine Auffälligkeiten, 1 = verwundbar/unklar, 2 = Indikatoren für Kompromittierung gefunden
    Quellen : Microsoft MSRC, CERT-EU 2026-024, Bitdefender-, Talos-, watchTowr-, Tenable-Advisories (Stand 11.12.2026)
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 365)][int]$Days = 14,
    [string]$OutputPath = (Join-Path (Get-Location).Path 'IIS-CVE-Report'),
    [version]$HttpSysFixedVersion,
    [int]$MaxEvents = 100000,
    [int]$MaxSamples = 10,
    [switch]$SkipLogScan,
    [switch]$SkipFileScan
)

$ScriptVersion = '1.0.0'
$ErrorActionPreference = 'Continue'
$Since = (Get-Date).AddDays(-$Days)
$HostName = $env:COMPUTERNAME
$Stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$script:Findings = New-Object System.Collections.Generic.List[object]
$script:Cves = [ordered]@{}
$script:Lines = New-Object System.Collections.Generic.List[string]
$script:Blind = New-Object System.Collections.Generic.List[string]

# --------------------------------------------------------------------------------------
# Ausgabe-Helfer
# --------------------------------------------------------------------------------------
$SevColor = @{ OK = 'Green'; Info = 'Gray'; Low = 'Yellow'; Medium = 'Yellow'; High = 'Red'; Critical = 'Red' }

function Write-Out {
    param([string]$Text = '', [string]$Color = 'Gray')
    Write-Host $Text -ForegroundColor $Color
    $script:Lines.Add($Text)
}

function Write-Section {
    param([string]$Title)
    Write-Out ''
    Write-Out ('=' * 78) 'Cyan'
    Write-Out (" $Title") 'Cyan'
    Write-Out ('=' * 78) 'Cyan'
}

function Add-Finding {
    param(
        [Parameter(Mandatory)][string]$Category,
        [Parameter(Mandatory)][ValidateSet('OK', 'Info', 'Low', 'Medium', 'High', 'Critical')][string]$Severity,
        [Parameter(Mandatory)][string]$Title,
        [string[]]$Detail = @()
    )
    $Detail = @($Detail | Where-Object { $_ })
    $script:Findings.Add([pscustomobject]@{
            Category = $Category
            Severity = $Severity
            Title    = $Title
            Detail   = ($Detail -join "`n")
            Time     = (Get-Date).ToString('s')
        })
    $tag = '[{0}]' -f $Severity.ToUpper().PadRight(8)
    Write-Out ('{0} {1}' -f $tag, $Title) $SevColor[$Severity]
    $shown = 0
    foreach ($d in $Detail) {
        if ($shown -ge $MaxSamples) { break }
        Write-Out ('           {0}' -f $d) 'DarkGray'
        $shown++
    }
    if ($Detail.Count -gt $MaxSamples) {
        Write-Out ('           ... und {0} weitere (siehe Report)' -f ($Detail.Count - $MaxSamples)) 'DarkGray'
        foreach ($d in ($Detail | Select-Object -Skip $MaxSamples)) { $script:Lines.Add(('           {0}' -f $d)) }
    }
}

function Set-CveStatus {
    param(
        [string]$Cve, [string]$Name,
        [ValidateSet('PATCHED', 'LIKELY_PATCHED', 'MITIGATED', 'VULNERABLE', 'UNKNOWN', 'NOT_AFFECTED')][string]$Status,
        [string]$Reason, [string[]]$Detail = @()
    )
    $script:Cves[$Cve] = [pscustomobject]@{ Cve = $Cve; Name = $Name; Status = $Status; Reason = $Reason }
    $sev = switch ($Status) {
        'VULNERABLE' { 'High' }
        'UNKNOWN' { 'Medium' }
        'LIKELY_PATCHED' { 'Low' }
        'MITIGATED' { 'Low' }
        default { 'OK' }
    }
    Add-Finding -Category $Cve -Severity $sev -Title ('{0} ({1}): {2} - {3}' -f $Cve, $Name, $Status, $Reason) -Detail $Detail
}

# --------------------------------------------------------------------------------------
# Allgemeine Helfer
# --------------------------------------------------------------------------------------
function Get-OsLabel {
    param([int]$Build, [bool]$Server)
    if ($Server) {
        switch ($Build) {
            9200 { return 'Windows Server 2012' }
            9600 { return 'Windows Server 2012 R2' }
            14393 { return 'Windows Server 2016' }
            17763 { return 'Windows Server 2019' }
            20348 { return 'Windows Server 2022' }
            default { if ($Build -ge 26100) { return 'Windows Server 2025' } else { return "Windows Server (Build $Build)" } }
        }
    }
    switch ($Build) {
        17763 { return 'Windows 10 1809' }
        19044 { return 'Windows 10 21H2' }
        19045 { return 'Windows 10 22H2' }
        22621 { return 'Windows 11 22H2' }
        22631 { return 'Windows 11 23H2' }
        26100 { return 'Windows 11 24H2' }
        26200 { return 'Windows 11 25H2' }
        26300 { return 'Windows 11 26H2' }
        default { return "Windows (Build $Build)" }
    }
}

function Test-PendingReboot {
    $keys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    )
    foreach ($k in $keys) { if (Test-Path $k) { return $true } }
    return $false
}

function Get-FileProductVersion {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    $pv = (Get-Item -LiteralPath $Path).VersionInfo.ProductVersion
    if ($pv -match '\d+\.\d+\.\d+\.\d+') { return [version]$Matches[0] }
    return $null
}

function ConvertTo-LocalXPath {
    # Baut einen namespace-unabhängigen XPath (manche web.config haben ein xmlns)
    param([string[]]$Parts)
    return '/' + (($Parts | ForEach-Object { "/*[local-name()='$_']" }) -join '')
}

function Get-XmlAttr {
    param($Xml, [string[]]$Parts, [string]$Attr)
    $n = $Xml.SelectSingleNode((ConvertTo-LocalXPath $Parts))
    if ($n -and $n.Attributes[$Attr]) { return $n.Attributes[$Attr].Value }
    return $null
}

function Get-EventsSafe {
    param([hashtable]$Filter, [int]$Max)
    try {
        return @(Get-WinEvent -FilterHashtable $Filter -MaxEvents $Max -ErrorAction Stop)
    } catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return @() }
        if ($_.Exception.Message -match 'No events were found') { return @() }
        $script:Blind.Add(('Log {0} (ID {1}) nicht lesbar: {2}' -f $Filter.LogName, ($Filter.Id -join ','), $_.Exception.Message))
        return $null
    }
}

# Prozessnamen, die als Kind von w3wp.exe nicht auftauchen sollten
$SuspiciousChildren = @('cmd.exe', 'powershell.exe', 'pwsh.exe', 'sqlps.exe', 'whoami.exe', 'hostname.exe', 'nslookup.exe',
    'mshta.exe', 'certutil.exe', 'bitsadmin.exe', 'curl.exe', 'net.exe', 'net1.exe', 'ipconfig.exe', 'tasklist.exe',
    'netstat.exe', 'systeminfo.exe', 'quser.exe', 'schtasks.exe', 'reg.exe', 'wmic.exe', 'rundll32.exe', 'regsvr32.exe',
    'wscript.exe', 'cscript.exe', 'route.exe', 'arp.exe', 'nltest.exe', 'klist.exe')
$MediumChildren = @('vbc.exe')   # VB-Compiler: bei NemesIIS beobachtet, aber auch legitim bei VB.NET-Sites

# Bekannte Indikatoren aus öffentlichen Advisories (Stand 11.12.2026)
$BadIps = @('38.33.137.165', '149.104.83.63', '182.255.88.100', '179.43.175.22')
$BadIpPrefix = '38.33.137.'
$BadProcNames = @('winsvc.exe', 'winhost.exe', 'cve.exe', 'godpotato.exe', 'goodpotato.exe', 'printspoofer.exe',
    'mimikatz.exe', 'avkiller.exe')

# IISCVE-SELF-EXCLUDE-MARKER: Dieser Marker erlaubt es, die eigenen ScriptBlock-Logs (4104) aus der Suche auszunehmen,
# weil dort naturgemäß alle gesuchten Muster als Text vorkommen.

# --------------------------------------------------------------------------------------
# Start / Systemüberblick
# --------------------------------------------------------------------------------------
Write-Out ''
Write-Out ("IIS-CVE-Scan v{0}  |  Host: {1}  |  {2}" -f $ScriptVersion, $HostName, (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')) 'Cyan'
Write-Out ("Zeitraum Hunting: letzte {0} Tage (ab {1:yyyy-MM-dd HH:mm})" -f $Days, $Since) 'Cyan'

$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$osBuild = [int]$cv.CurrentBuildNumber
$osUbr = 0
if ($cv.PSObject.Properties['UBR']) { $osUbr = [int]$cv.UBR }
$osCim = Get-CimInstance Win32_OperatingSystem
$isServer = ($osCim.ProductType -ne 1)
$osLabel = Get-OsLabel -Build $osBuild -Server $isServer
$pendingReboot = Test-PendingReboot
$hotfixes = @(Get-HotFix -ErrorAction SilentlyContinue)
$hotfixIds = @($hotfixes | ForEach-Object { $_.HotFixID })
$bootTime = $osCim.LastBootUpTime

# .NET-Update-KBs (Dezember-Patchday), damit sie bei der Heuristik für den HTTP.sys-Patch nicht mitzählen
$DotNetKbs = @('KB5137282', 'KB5137284', 'KB5137285', 'KB5137286', 'KB5137287', 'KB5137288', 'KB5137289', 'KB5137290',
    'KB5137295', 'KB5137297', 'KB5137299', 'KB5138063', 'KB5134786')

Write-Section 'Systemüberblick'
Write-Out ("Betriebssystem : {0}  (Build {1}.{2})" -f $osLabel, $osBuild, $osUbr)
Write-Out ("Letzter Boot   : {0:yyyy-MM-dd HH:mm}   Neustart ausstehend: {1}" -f $bootTime, $pendingReboot)

$iisInstalled = (Test-Path "$env:windir\System32\inetsrv\w3wp.exe") -and ($null -ne (Get-Service -Name W3SVC -ErrorAction SilentlyContinue))
$w3svc = Get-Service -Name W3SVC -ErrorAction SilentlyContinue
Write-Out ("IIS installiert: {0}   W3SVC-Status: {1}" -f $iisInstalled, $(if ($w3svc) { $w3svc.Status } else { 'n/a' }))

# IIS-Inventar aus applicationHost.config (ohne WebAdministration-Modul)
$sitePaths = New-Object System.Collections.Generic.List[string]
$logDirs = New-Object System.Collections.Generic.List[string]
$foreignModules = New-Object System.Collections.Generic.List[string]
$siteCount = 0
$ahc = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
if (Test-Path -LiteralPath $ahc) {
    try {
        [xml]$ahcXml = Get-Content -LiteralPath $ahc -Raw -ErrorAction Stop
        foreach ($vd in $ahcXml.SelectNodes('/configuration/system.applicationHost/sites/site/application/virtualDirectory')) {
            $p = [Environment]::ExpandEnvironmentVariables([string]$vd.physicalPath)
            if ($p -and (Test-Path -LiteralPath $p) -and -not $sitePaths.Contains($p)) { $sitePaths.Add($p) }
        }
        $siteCount = @($ahcXml.SelectNodes('/configuration/system.applicationHost/sites/site')).Count
        $defLog = $ahcXml.SelectSingleNode('/configuration/system.applicationHost/sites/siteDefaults/logFile/@directory')
        $d = if ($defLog) { $defLog.Value } else { '%SystemDrive%\inetpub\logs\LogFiles' }
        $logDirs.Add([Environment]::ExpandEnvironmentVariables($d))
        foreach ($lf in $ahcXml.SelectNodes('/configuration/system.applicationHost/sites/site/logFile/@directory')) {
            $d2 = [Environment]::ExpandEnvironmentVariables($lf.Value)
            if (-not $logDirs.Contains($d2)) { $logDirs.Add($d2) }
        }
        foreach ($m in $ahcXml.SelectNodes('/configuration/system.webServer/globalModules/add')) {
            $img = [Environment]::ExpandEnvironmentVariables([string]$m.image)
            if ($img -and ($img -notlike "$env:windir\*") -and ($img -notlike "$env:ProgramFiles\*")) { $foreignModules.Add(('{0} -> {1}' -f $m.name, $img)) }
        }
    } catch {
        $script:Blind.Add("applicationHost.config nicht lesbar: $($_.Exception.Message)")
    }
}
$defaultLogDir = Join-Path $env:SystemDrive 'inetpub\logs\LogFiles'
if (-not $logDirs.Contains($defaultLogDir)) { $logDirs.Add($defaultLogDir) }
Write-Out ("IIS-Sites      : {0}   Web-Roots: {1}" -f $siteCount, $sitePaths.Count)
foreach ($sp in $sitePaths) { Write-Out ("                 {0}" -f $sp) 'DarkGray' }

# web.config-Analyse (Legacy-Modus, Forms-Auth)
$appInfo = New-Object System.Collections.Generic.List[object]
foreach ($sp in $sitePaths) {
    $cfg = Join-Path $sp 'web.config'
    if (-not (Test-Path -LiteralPath $cfg)) { continue }
    try { [xml]$wx = Get-Content -LiteralPath $cfg -Raw -ErrorAction Stop } catch { continue }
    $isCore = ($null -ne $wx.SelectSingleNode((ConvertTo-LocalXPath @('configuration', 'system.webServer', 'aspNetCore')))) -and
              ($null -eq $wx.SelectSingleNode((ConvertTo-LocalXPath @('configuration', 'system.web'))))
    $rt = Get-XmlAttr $wx @('configuration', 'system.web', 'httpRuntime') 'targetFramework'
    $co = Get-XmlAttr $wx @('configuration', 'system.web', 'compilation') 'targetFramework'
    $am = Get-XmlAttr $wx @('configuration', 'system.web', 'authentication') 'mode'
    $deny = $wx.SelectNodes("//*[local-name()='authorization']/*[local-name()='deny']")
    $tf = if ($rt) { $rt } elseif ($co) { $co } else { $null }
    $legacy = $true
    $tfv = $null
    if ($tf -and [version]::TryParse($tf, [ref]$tfv)) { $legacy = ($tfv -lt [version]'4.6.2') }
    $appInfo.Add([pscustomobject]@{
            Path = $sp; Core = $isCore; TargetFramework = $tf; Legacy = $legacy
            Forms = ($am -eq 'Forms'); HasDeny = (@($deny).Count -gt 0)
        })
}
$aspNetApps = @($appInfo | Where-Object { -not $_.Core })
$legacyApps = @($aspNetApps | Where-Object { $_.Legacy })
$formsApps = @($aspNetApps | Where-Object { $_.Forms -and $_.HasDeny })
Write-Out ("ASP.NET-Apps   : {0} (davon Legacy-Modus <4.6.2/undeklariert: {1}; Forms-Auth + Zugriffsregeln: {2})" -f $aspNetApps.Count, $legacyApps.Count, $formsApps.Count)

# Audit-Lücken erkennen (wichtig für die Aussagekraft des Hunting-Teils)
$procAuditOn = $false
try {
    $ap = & auditpol.exe /get /subcategory:"{0CCE922B-69AE-11D9-BED3-505054503030}" 2>$null
    if ($ap -match '(?i)(Success|Erfolg)') { $procAuditOn = $true }
} catch { }
$cmdLineOn = $false
$cl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -Name ProcessCreationIncludeCmdLine_Enabled -ErrorAction SilentlyContinue
if ($cl -and $cl.ProcessCreationIncludeCmdLine_Enabled -eq 1) { $cmdLineOn = $true }
$sysmonLog = Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -ErrorAction SilentlyContinue
$psSbl = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -Name EnableScriptBlockLogging -ErrorAction SilentlyContinue
$psSblOn = ($psSbl -and $psSbl.EnableScriptBlockLogging -eq 1)
Write-Out ("Prozess-Audit (4688): {0}   Kommandozeile: {1}   Sysmon: {2}   PS-ScriptBlock-Logging: {3}" -f $procAuditOn, $cmdLineOn, [bool]$sysmonLog, $psSblOn)
if (-not $procAuditOn -and -not $sysmonLog) {
    $script:Blind.Add('Weder Prozess-Auditing (4688) noch Sysmon aktiv: Die Suche nach w3wp.exe-Kindprozessen ist blind. Ein "sauberes" Ergebnis hat dort keine Aussagekraft.')
}
if (-not $psSblOn) {
    $script:Blind.Add('PowerShell-ScriptBlock-Logging ist nicht per Richtlinie aktiviert: Stager-Skripte (AMSI-Bypass etc.) sind eventuell nicht protokolliert.')
}

# ======================================================================================
# TEIL 1: VERWUNDBARKEIT
# ======================================================================================
Write-Section 'TEIL 1: Verwundbarkeit / Patch-Stand'

# ---------------------------------------------------------- CVE-2026-142748 (NemesIIS)
Write-Out ''
Write-Out '--- CVE-2026-142748 "NemesIIS" (.NET Framework / ASP.NET, CVSS 9.8) ---' 'White'
$cve1 = 'CVE-2026-142748'
if ($osBuild -le 9600) {
    if ($iisInstalled) {
        Set-CveStatus $cve1 'NemesIIS' 'VULNERABLE' "Für $osLabel gibt es keinen Patch. IIS mit ASP.NET ist laut Forschern betroffen: Host isolieren oder außer Betrieb nehmen."
    } else {
        Set-CveStatus $cve1 'NemesIIS' 'NOT_AFFECTED' 'IIS nicht installiert'
    }
} elseif (-not $iisInstalled) {
    Set-CveStatus $cve1 'NemesIIS' 'NOT_AFFECTED' 'IIS nicht installiert (nur IIS mit ASP.NET Framework ist angreifbar)'
} else {
    $results = New-Object System.Collections.Generic.List[object]
    foreach ($arch in @('Framework64', 'Framework')) {
        # .NET 4.x
        $sw4 = Join-Path $env:windir "Microsoft.NET\$arch\v4.0.30319\System.Web.dll"
        $v4 = Get-FileProductVersion $sw4
        if ($v4) {
            $fixed = $null
            if ($v4.Major -eq 4 -and $v4.Minor -eq 8 -and $v4.Build -ge 9000) { $fixed = [version]'4.8.9366.0'; $br = '4.8.1' }
            elseif ($v4.Major -eq 4 -and $v4.Minor -eq 8) { $fixed = [version]'4.8.4813.0'; $br = '4.8' }
            elseif ($v4.Major -eq 4 -and $v4.Minor -eq 7) { $fixed = [version]'4.7.4152.0'; $br = '4.6.2-4.7.2' }
            if ($fixed) {
                $results.Add([pscustomobject]@{ Where = "$arch .NET $br"; Have = $v4; Need = $fixed; Ok = ($v4 -ge $fixed) })
            } else {
                $results.Add([pscustomobject]@{ Where = "$arch .NET 4.x"; Have = $v4; Need = $null; Ok = $null })
            }
        }
        # .NET 3.5 (System.Web 2.0.50727)
        $net35 = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5' -ErrorAction SilentlyContinue
        $sw2 = Join-Path $env:windir "Microsoft.NET\$arch\v2.0.50727\System.Web.dll"
        $v2 = Get-FileProductVersion $sw2
        if ($v2 -and $net35 -and $net35.Install -eq 1) {
            $need2rev = if ($osBuild -le 14393) { 8990 } elseif ($osBuild -le 17763) { 9077 } else { 9192 }
            $need2 = [version]("2.0.50727.$need2rev")
            $results.Add([pscustomobject]@{ Where = "$arch .NET 3.5"; Have = $v2; Need = $need2; Ok = ($v2 -ge $need2) })
        }
    }
    $detail = @()
    foreach ($r in $results) {
        $needTxt = if ($r.Need) { $r.Need } else { 'unbekannter Zweig - manuell gegen MSRC prüfen' }
        $state = if ($null -eq $r.Ok) { '?' } elseif ($r.Ok) { 'ok' } else { 'VERWUNDBAR' }
        $detail += ('{0}: System.Web {1}, Mindestversion {2} -> {3}' -f $r.Where, $r.Have, $needTxt, $state)
    }
    $bad = @($results | Where-Object { $_.Ok -eq $false })
    $unk = @($results | Where-Object { $null -eq $_.Ok })
    if ($results.Count -eq 0) {
        Set-CveStatus $cve1 'NemesIIS' 'UNKNOWN' 'System.Web.dll nicht gefunden - .NET-Stand nicht bestimmbar'
    } elseif ($bad.Count -gt 0) {
        Set-CveStatus $cve1 'NemesIIS' 'VULNERABLE' 'Dezember-.NET-Update fehlt (Patchday 08.12.2026)' $detail
    } elseif ($unk.Count -gt 0) {
        Set-CveStatus $cve1 'NemesIIS' 'UNKNOWN' 'Mindestens ein .NET-Zweig konnte nicht bewertet werden' $detail
    } elseif ($pendingReboot) {
        Set-CveStatus $cve1 'NemesIIS' 'LIKELY_PATCHED' 'Version ok, aber Neustart ausstehend - nach Neustart erneut prüfen' $detail
    } else {
        Set-CveStatus $cve1 'NemesIIS' 'PATCHED' 'Alle erkannten .NET-Zweige auf oder über dem Fix-Stand' $detail
    }
    if ($legacyApps.Count -gt 0) {
        Add-Finding $cve1 'Medium' ('{0} ASP.NET-App(s) im Legacy-Modus (targetFramework <4.6.2 oder undeklariert) - gelten als besonders anfällig' -f $legacyApps.Count) `
        (@($legacyApps | ForEach-Object { '{0}  (targetFramework: {1})' -f $_.Path, $(if ($_.TargetFramework) { $_.TargetFramework } else { 'undeklariert' }) }))
    }
    Add-Finding $cve1 'Info' 'Nach dem Patchen: ASP.NET-MachineKeys rotieren, falls Kompromittierungsverdacht (Patch schließt das Leck nicht). Erst Indikatoren prüfen, dann rotieren.'
}

# ---------------------------------------------------------- CVE-2026-145705 (IIS2Bleed)
Write-Out ''
Write-Out '--- CVE-2026-145705 "IIS2Bleed" (HTTP.sys HTTP/2 + HTTP/3 Range-Requests, CVSS 7.5) ---' 'White'
$cve2 = 'CVE-2026-145705'
$affected2 = ((@(17763, 19044, 19045, 20348) -contains $osBuild) -or ($osBuild -ge 26100))
if (-not $affected2) {
    Set-CveStatus $cve2 'IIS2Bleed' 'NOT_AFFECTED' "$osLabel (Build $osBuild) steht laut CERT-EU nicht in der Liste betroffener Versionen"
} else {
    $httpPar = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' -ErrorAction SilentlyContinue
    function Get-RegDword { param($Obj, [string]$Name) if ($Obj -and $Obj.PSObject.Properties[$Name]) { return [int]$Obj.$Name } return $null }
    $h2tls = Get-RegDword $httpPar 'EnableHttp2Tls'
    $h2clr = Get-RegDword $httpPar 'EnableHttp2Cleartext'
    $h3 = Get-RegDword $httpPar 'EnableHttp3'
    $mitigated = (($h2tls -eq 0) -and ($h2clr -eq 0) -and ($h3 -eq 0))
    $fmt = { param($v) if ($null -eq $v) { 'nicht gesetzt (Standard = aktiv)' } else { "$v" } }
    $detail = @(
        ('EnableHttp2Tls      = {0}' -f (& $fmt $h2tls)),
        ('EnableHttp2Cleartext= {0}' -f (& $fmt $h2clr)),
        ('EnableHttp3         = {0}' -f (& $fmt $h3))
    )
    $sys = Join-Path $env:windir 'System32\drivers\http.sys'
    $httpSysVer = Get-FileProductVersion $sys
    $detail += ('http.sys Version: {0}' -f $httpSysVer)

    # Heuristik für den Patch-Stand: ein nicht-.NET-Sicherheitsupdate ab dem Patchday 08.12.2026
    $decUpdates = @($hotfixes | Where-Object { $_.InstalledOn -and $_.InstalledOn -ge [datetime]'2026-12-08' -and $DotNetKbs -notcontains $_.HotFixID })
    if ($HttpSysFixedVersion) {
        if ($httpSysVer -and $httpSysVer -ge $HttpSysFixedVersion) {
            Set-CveStatus $cve2 'IIS2Bleed' 'PATCHED' ("http.sys {0} >= {1}" -f $httpSysVer, $HttpSysFixedVersion) $detail
        } elseif ($mitigated) {
            Set-CveStatus $cve2 'IIS2Bleed' 'MITIGATED' 'http.sys zu alt, aber HTTP/2 und HTTP/3 sind abgeschaltet (Neustart nötig, falls frisch gesetzt)' $detail
        } else {
            Set-CveStatus $cve2 'IIS2Bleed' 'VULNERABLE' ("http.sys {0} < {1}" -f $httpSysVer, $HttpSysFixedVersion) $detail
        }
    } elseif ($decUpdates.Count -gt 0) {
        $detail += ('Updates ab 08.12.2026: ' + (($decUpdates | ForEach-Object { '{0} ({1:yyyy-MM-dd})' -f $_.HotFixID, $_.InstalledOn }) -join ', '))
        $st = if ($pendingReboot) { 'UNKNOWN' } else { 'LIKELY_PATCHED' }
        $why = if ($pendingReboot) { 'Dezember-Update installiert, aber Neustart ausstehend' } else { 'Dezember-Update installiert (Heuristik - KB gegen MSRC prüfen oder -HttpSysFixedVersion angeben)' }
        Set-CveStatus $cve2 'IIS2Bleed' $st $why $detail
    } elseif ($mitigated) {
        Set-CveStatus $cve2 'IIS2Bleed' 'MITIGATED' 'Kein Dezember-Update gefunden, aber HTTP/2 und HTTP/3 sind in HTTP.sys abgeschaltet' $detail
    } else {
        Set-CveStatus $cve2 'IIS2Bleed' 'VULNERABLE' 'Kein Update ab dem Patchday 08.12.2026 gefunden und HTTP/2 + HTTP/3 sind nicht abgeschaltet' $detail
    }
    if (-not $iisInstalled) {
        Add-Finding $cve2 'Info' 'IIS ist nicht installiert, aber HTTP.sys wird auch von anderen Diensten genutzt (WinRM, WSUS, SSRS, ADFS ...). Nur relevant, wenn HTTP/2/3 dort exponiert ist.'
    }
    # 8.3-Kurznamen erleichtern den web.config-Leak
    try {
        $fsText = (& fsutil.exe 8dot3name query $env:SystemDrive 2>$null) -join ' '
        if ($fsText -match '(?i)volume state( is)?:\s*0\b') {
            Add-Finding $cve2 'Low' ('8.3-Kurznamen auf {0} aktiv: erleichtern den Zugriff auf web.config (WEB~1.CON) über IIS2Bleed' -f $env:SystemDrive)
        }
    } catch { }
}

# ---------------------------------------------------------- CVE-2026-105519
Write-Out ''
Write-Out '--- CVE-2026-105519 (IIS Path-Equivalence / Auth-Bypass, CVSS 8.1, Out-of-Band 10.12.2026) ---' 'White'
$cve3 = 'CVE-2026-105519'
if (-not $iisInstalled) {
    Set-CveStatus $cve3 'IIS Auth-Bypass' 'NOT_AFFECTED' 'IIS nicht installiert'
} elseif ($osBuild -le 9600) {
    Set-CveStatus $cve3 'IIS Auth-Bypass' 'UNKNOWN' "Für $osLabel ist laut CERT-EU kein Fix gelistet - Host isolieren oder außer Betrieb nehmen"
} else {
    $fixes = @(
        @{ Name = 'Windows Server 2022'; Build = 20348; Server = $true; MinUbr = 6019; Kbs = @('KB5143584') },
        @{ Name = 'Windows Server 2025'; Build = 26100; Server = $true; MinUbr = $null; Kbs = @('KB5143580', 'KB5143588') },
        @{ Name = 'Windows 11 24H2'; Build = 26100; Server = $false; MinUbr = 1025; Kbs = @('KB5143579') },
        @{ Name = 'Windows 11 25H2'; Build = 26200; Server = $false; MinUbr = 1025; Kbs = @('KB5143579') },
        @{ Name = 'Windows 11 26H2'; Build = 26300; Server = $false; MinUbr = 1025; Kbs = @('KB5143579') }
    )
    $match = $fixes | Where-Object { $_.Build -eq $osBuild -and $_.Server -eq $isServer } | Select-Object -First 1
    $detail = @("OS-Build $osBuild.$osUbr")
    if ($match) {
        $kbHit = @($match.Kbs | Where-Object { $hotfixIds -contains $_ })
        $ubrOk = ($null -ne $match.MinUbr) -and ($osUbr -ge $match.MinUbr)
        if ($match.MinUbr) { $detail += ('{0}: Fix ab Build {1}.{2} ({3})' -f $match.Name, $osBuild, $match.MinUbr, ($match.Kbs -join ', ')) }
        else { $detail += ('{0}: Fix über {1} (UBR nicht veröffentlicht)' -f $match.Name, ($match.Kbs -join ' bzw. ')) }
        if ($ubrOk -or $kbHit.Count -gt 0) {
            if ($pendingReboot) {
                Set-CveStatus $cve3 'IIS Auth-Bypass' 'LIKELY_PATCHED' 'Fix installiert, Neustart ausstehend' $detail
            } else {
                Set-CveStatus $cve3 'IIS Auth-Bypass' 'PATCHED' ('Fix vorhanden ({0})' -f $(if ($kbHit) { $kbHit -join ', ' } else { "UBR $osUbr" })) $detail
            }
        } else {
            Set-CveStatus $cve3 'IIS Auth-Bypass' 'VULNERABLE' 'Out-of-Band-Update vom 10.12.2026 fehlt' $detail
        }
    } else {
        # Server 2016/2019, Windows 10: KB-Nummern lagen mir nicht vor -> Heuristik über Installationsdatum
        $oob = @($hotfixes | Where-Object { $_.InstalledOn -and $_.InstalledOn -ge [datetime]'2026-12-10' -and $DotNetKbs -notcontains $_.HotFixID })
        if ($oob.Count -gt 0) {
            $detail += ('Updates ab 10.12.2026: ' + (($oob | ForEach-Object { '{0} ({1:yyyy-MM-dd})' -f $_.HotFixID, $_.InstalledOn }) -join ', '))
            Set-CveStatus $cve3 'IIS Auth-Bypass' 'LIKELY_PATCHED' "Update ab 10.12.2026 installiert (Heuristik für $osLabel - KB im MSRC-Eintrag gegenprüfen)" $detail
        } else {
            Set-CveStatus $cve3 'IIS Auth-Bypass' 'UNKNOWN' "Für $osLabel keine bekannte KB hinterlegt und kein Update ab 10.12.2026 gefunden - MSRC-Eintrag prüfen" $detail
        }
    }
    if ($formsApps.Count -gt 0) {
        Add-Finding $cve3 'Medium' ('{0} ASP.NET-App(s) erfüllen die Ausnutzungsvoraussetzung (Forms-Authentication + konfigurierte Zugriffsregeln)' -f $formsApps.Count) @($formsApps | ForEach-Object { $_.Path })
    } else {
        Add-Finding $cve3 'Info' 'Keine Web-Roots mit Forms-Authentication + deny-Regeln in der Haupt-web.config gefunden (Unterordner-Configs und inetmgr-Konfiguration wurden nicht ausgewertet)'
    }
    Add-Finding $cve3 'Info' 'Microsoft nennt zusätzlich das .NET-Dezember-Update (NemesIIS) als erforderlich. Für diese CVE sind keine validierten IOCs veröffentlicht - siehe Teil 2.'
}

# ======================================================================================
# TEIL 2: KOMPROMITTIERUNGS-CHECK
# ======================================================================================
Write-Section 'TEIL 2: Kompromittierungs-Check (Hunting)'

# ---------------------------------------------------------- 2.1 Prozess-Events
Write-Out ''
Write-Out '--- 2.1 Prozesserstellung: w3wp.exe-Kindprozesse und bekannte Kommandozeilen ---' 'White'
$cmdRx = [regex]::new('(?i)NEMESIIS|-OutPutFormat\s+Text\s+-Enc|GodPotato|GoodPotato|PrintSpoofer|mimikatz|avkiller|winsvc\.exe|\\WinHost\\|cve\.exe|svc_iis[0-9a-f]{6}|amsiInitFailed|net\s+localgroup\s+administrators\s+svc_iis')
$w3Hits = New-Object System.Collections.Generic.List[string]
$w3HitsMed = New-Object System.Collections.Generic.List[string]
$cmdHits = New-Object System.Collections.Generic.List[string]

if ($procAuditOn) {
    $ev = Get-EventsSafe @{ LogName = 'Security'; Id = 4688; StartTime = $Since } $MaxEvents
    if ($null -ne $ev) {
        Write-Out ("Security 4688: {0} Events ausgewertet" -f $ev.Count) 'DarkGray'
        foreach ($e in $ev) {
            $p = $e.Properties
            if ($p.Count -lt 14) { continue }
            $child = [string]$p[5].Value
            $parent = [string]$p[13].Value
            $cmd = [string]$p[8].Value
            $cn = [System.IO.Path]::GetFileName($child).ToLower()
            if ($parent -match '(?i)\\w3wp\.exe$') {
                $line = '{0:yyyy-MM-dd HH:mm:ss} w3wp.exe -> {1}  {2}' -f $e.TimeCreated, $child, $cmd
                if ($SuspiciousChildren -contains $cn) { $w3Hits.Add($line) } elseif ($MediumChildren -contains $cn) { $w3HitsMed.Add($line) }
            }
            if ($cmd -and $cmdRx.IsMatch($cmd)) { $cmdHits.Add(('{0:yyyy-MM-dd HH:mm:ss} {1}  {2}' -f $e.TimeCreated, $child, $cmd)) }
        }
    }
}
if ($sysmonLog) {
    $ev = Get-EventsSafe @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; StartTime = $Since } $MaxEvents
    if ($null -ne $ev) {
        Write-Out ("Sysmon 1     : {0} Events ausgewertet" -f $ev.Count) 'DarkGray'
        foreach ($e in $ev) {
            try {
                $x = [xml]$e.ToXml()
                $d = @{}
                foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
                $cn = [System.IO.Path]::GetFileName([string]$d['Image']).ToLower()
                if ([string]$d['ParentImage'] -match '(?i)\\w3wp\.exe$') {
                    $line = '{0:yyyy-MM-dd HH:mm:ss} w3wp.exe -> {1}  {2}' -f $e.TimeCreated, $d['Image'], $d['CommandLine']
                    if ($SuspiciousChildren -contains $cn) { $w3Hits.Add($line) } elseif ($MediumChildren -contains $cn) { $w3HitsMed.Add($line) }
                }
                if ($d['CommandLine'] -and $cmdRx.IsMatch([string]$d['CommandLine'])) { $cmdHits.Add(('{0:yyyy-MM-dd HH:mm:ss} {1}  {2}' -f $e.TimeCreated, $d['Image'], $d['CommandLine'])) }
            } catch { }
        }
    }
}
if ($w3Hits.Count -gt 0) {
    Add-Finding 'IOC' 'Critical' ('w3wp.exe startet verdächtige Kindprozesse ({0}x) - typisch für Webshell/RCE (NemesIIS)' -f $w3Hits.Count) $w3Hits
} elseif ($procAuditOn -or $sysmonLog) {
    Add-Finding 'IOC' 'OK' 'Keine verdächtigen w3wp.exe-Kindprozesse im Auswertezeitraum'
}
if ($w3HitsMed.Count -gt 0) {
    Add-Finding 'IOC' 'Medium' ('w3wp.exe startet vbc.exe ({0}x) - bei NemesIIS beobachtet; harmlos nur bei VB.NET-Sites' -f $w3HitsMed.Count) $w3HitsMed
}
if ($cmdHits.Count -gt 0) {
    Add-Finding 'IOC' 'Critical' ('Prozess-Kommandozeilen mit bekannten Angriffsmustern ({0}x)' -f $cmdHits.Count) $cmdHits
}

# ---------------------------------------------------------- 2.2 PowerShell-Logs
Write-Out ''
Write-Out '--- 2.2 PowerShell-ScriptBlock-Logs (4104) ---' 'White'
$psRx = [regex]::new('(?i)NEMESIIS|amsiInitFailed|AmsiUtils|GodPotato|GoodPotato|Invoke-Mimikatz|\\pipe\\spoolss|avkiller|ARTEX-P5|MARKEROK')
$ev = Get-EventsSafe @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104; StartTime = $Since } $MaxEvents
if ($null -eq $ev) {
    # Fehler wurde bereits unter "Blind" vermerkt
} elseif ($ev.Count -eq 0) {
    Add-Finding 'IOC' 'Info' 'Keine ScriptBlock-Events (4104) im Zeitraum - Logging evtl. nicht aktiv'
} else {
    $psHits = New-Object System.Collections.Generic.List[string]
    # Eigene Skriptläufe ausnehmen (alle Chunks eines ScriptBlocks teilen sich dieselbe ScriptBlockId)
    $selfIds = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($e in $ev) {
        if ($e.Message -and $e.Message.Contains('IISCVE-SELF-EXCLUDE-MARKER') -and $e.Properties.Count -ge 4) { [void]$selfIds.Add([string]$e.Properties[3].Value) }
    }
    foreach ($e in $ev) {
        $m = $e.Message
        if ($e.Properties.Count -ge 5) {
            if ($selfIds.Contains([string]$e.Properties[3].Value) -or ([string]$e.Properties[4].Value -match 'Test-IISCveCompromise')) { continue }
        }
        if ($m -and $psRx.IsMatch($m)) {
            $snippet = ($psRx.Match($m).Value)
            $psHits.Add(('{0:yyyy-MM-dd HH:mm:ss} Treffer "{1}" (Event-Record {2})' -f $e.TimeCreated, $snippet, $e.RecordId))
        }
    }
    if ($psHits.Count -gt 0) { Add-Finding 'IOC' 'Critical' ('PowerShell-ScriptBlocks mit bekannten Angriffsmustern ({0}x)' -f $psHits.Count) $psHits }
    else { Add-Finding 'IOC' 'OK' ('{0} ScriptBlock-Events geprüft, keine bekannten Muster' -f $ev.Count) }
}

# ---------------------------------------------------------- 2.3 Dateisystem
Write-Out ''
Write-Out '--- 2.3 Dateisystem: Drop-Dateien, Webshells ---' 'White'
if ($SkipFileScan) {
    Write-Out 'übersprungen (-SkipFileScan)' 'DarkGray'
} else {
    # Temp-Verzeichnisse einsammeln
    $tempDirs = New-Object System.Collections.Generic.List[string]
    foreach ($t in @("$env:windir\Temp", "$env:windir\ServiceProfiles\NetworkService\AppData\Local\Temp", "$env:windir\ServiceProfiles\LocalService\AppData\Local\Temp",
            "$env:windir\System32\config\systemprofile\AppData\Local\Temp", "$env:windir\SysWOW64\config\systemprofile\AppData\Local\Temp")) {
        if (Test-Path -LiteralPath $t) { $tempDirs.Add($t) }
    }
    foreach ($u in (Get-ChildItem 'C:\Users' -Directory -Force -ErrorAction SilentlyContinue)) {
        $t = Join-Path $u.FullName 'AppData\Local\Temp'
        if (Test-Path -LiteralPath $t) { $tempDirs.Add($t) }
    }
    $iocFiles = New-Object System.Collections.Generic.List[string]    # eindeutig
    $weakFiles = New-Object System.Collections.Generic.List[string]   # nur Namensmuster
    foreach ($t in $tempDirs) {
        foreach ($pat in @('o_??????.txt', 'b.dat', 'i.bat', 'cve.exe*', 'avkiller*', 'svchost.exe')) {
            foreach ($f in (Get-ChildItem -LiteralPath $t -Filter $pat -File -Force -ErrorAction SilentlyContinue)) {
                $info = '{0}  ({1:yyyy-MM-dd HH:mm}, {2} B)' -f $f.FullName, $f.LastWriteTime, $f.Length
                if ($pat -in @('cve.exe*', 'avkiller*', 'svchost.exe')) { $iocFiles.Add($info); continue }
                if ($pat -eq 'o_??????.txt') {
                    $hit = Select-String -LiteralPath $f.FullName -Pattern 'NEMESIIS' -SimpleMatch -Quiet -ErrorAction SilentlyContinue
                    if ($hit) { $iocFiles.Add($info + ' [Inhalt: NEMESIIS-Marker]') } else { $weakFiles.Add($info + ' [nur Namensmuster]') }
                } else {
                    $weakFiles.Add($info + ' [nur Namensmuster]')
                }
            }
        }
        # Rohe Ausgabedateien "o" und "e" im Temp (nur mit NEMESIIS-Marker werten)
        foreach ($nm in @('o', 'e')) {
            $fp = Join-Path $t $nm
            if (Test-Path -LiteralPath $fp -PathType Leaf) {
                if (Select-String -LiteralPath $fp -Pattern 'NEMESIIS' -SimpleMatch -Quiet -ErrorAction SilentlyContinue) { $iocFiles.Add("$fp [Inhalt: NEMESIIS-Marker]") }
            }
        }
    }
    foreach ($fp in @("$env:ProgramData\winsvc.exe", "$env:ProgramData\WinHost\winhost.exe")) {
        if (Test-Path -LiteralPath $fp) { $iocFiles.Add($fp) }
    }
    foreach ($f in (Get-ChildItem -LiteralPath "$env:windir\System32" -Filter 'svchost.*' -File -Force -ErrorAction SilentlyContinue)) {
        if ($f.Name -match '^svchost\.[A-Za-z0-9]{5}$') { $iocFiles.Add(('{0}  (Ransomware-Muster "svchost.<5 Zeichen>")' -f $f.FullName)) }
    }
    $uniq = @($iocFiles | Select-Object -Unique)
    $uniqWeak = @($weakFiles | Select-Object -Unique)
    if ($uniq.Count -gt 0) { Add-Finding 'IOC' 'Critical' ('Bekannte Drop-/Staging-Dateien gefunden ({0})' -f $uniq.Count) $uniq }
    if ($uniqWeak.Count -gt 0) { Add-Finding 'IOC' 'High' ('Dateien mit Namen aus Angriffsberichten (o_xxxxxx.txt, b.dat, i.bat) ohne bestätigenden Inhalt ({0}) - prüfen' -f $uniqWeak.Count) $uniqWeak }
    if ($uniq.Count -eq 0 -and $uniqWeak.Count -eq 0) { Add-Finding 'IOC' 'OK' 'Keine bekannten Drop-Dateien in Temp/ProgramData/System32 gefunden' }

    # Webshells in den Web-Roots
    if ($sitePaths.Count -gt 0) {
        $scriptExt = @('*.aspx', '*.ashx', '*.asmx', '*.asp', '*.cshtml', '*.php', '*.jsp')
        $allScripts = New-Object System.Collections.Generic.List[object]
        foreach ($sp in $sitePaths) {
            foreach ($f in (Get-ChildItem -LiteralPath $sp -Recurse -File -Force -Include $scriptExt -ErrorAction SilentlyContinue)) { $allScripts.Add($f) }
        }
        $vti = @($allScripts | Where-Object { $_.Name -match '^_vti_[0-9a-fA-F]{6}\.aspx$' })
        if ($vti.Count -gt 0) {
            Add-Finding 'IOC' 'Critical' ('Webshell-Namensmuster "_vti_<6 hex>.aspx" gefunden ({0})' -f $vti.Count) @($vti | ForEach-Object { '{0}  ({1:yyyy-MM-dd HH:mm}, {2} B)' -f $_.FullName, $_.LastWriteTime, $_.Length })
        }
        $inClient = @($allScripts | Where-Object { $_.FullName -match '(?i)\\(aspnet_client|system_web|App_Start)\\' -and $_.Extension -ne '.cshtml' -and $_.Name -notmatch '^_vti_' })
        if ($inClient.Count -gt 0) {
            Add-Finding 'IOC' 'High' ('Skriptdateien in aspnet_client/system_web/App_Start (dort normalerweise keine .aspx) ({0})' -f $inClient.Count) @($inClient | ForEach-Object { '{0}  ({1:yyyy-MM-dd HH:mm})' -f $_.FullName, $_.LastWriteTime })
        }
        $recent = @($allScripts | Where-Object { $_.LastWriteTime -ge $Since -or $_.CreationTime -ge $Since })
        $wsRx = [regex]::new('(?i)Process\.Start|ProcessStartInfo|System\.Diagnostics\.Process|Assembly\.Load|FromBase64String|cmd\.exe\s*/c|Request(\.Form|\.QueryString|\.Params|\[)[^;]{0,80}(cmd|exec|shell)|WScript\.Shell')
        $sus = New-Object System.Collections.Generic.List[string]
        foreach ($f in $recent) {
            if ($f.Length -gt 2MB) { continue }
            try {
                $txt = Get-Content -LiteralPath $f.FullName -Raw -ErrorAction Stop
                if ($txt -and $wsRx.IsMatch($txt)) { $sus.Add(('{0}  ({1:yyyy-MM-dd HH:mm}, Muster: {2})' -f $f.FullName, $f.LastWriteTime, $wsRx.Match($txt).Value.Trim())) }
            } catch { }
        }
        if ($sus.Count -gt 0) { Add-Finding 'IOC' 'High' ('Kürzlich geänderte Skriptdateien mit Shell-/Exec-Mustern ({0}) - manuell prüfen' -f $sus.Count) $sus }
        if ($recent.Count -gt 0) {
            Add-Finding 'IOC' 'Info' ('{0} Skriptdateien in Web-Roots in den letzten {1} Tagen neu/geändert (mit Deployments abgleichen)' -f $recent.Count, $Days) @($recent | Sort-Object LastWriteTime -Descending | ForEach-Object { '{0:yyyy-MM-dd HH:mm}  {1}' -f $_.LastWriteTime, $_.FullName })
        } else {
            Add-Finding 'IOC' 'OK' ('Keine neuen/geänderten Skriptdateien in den Web-Roots ({0} Dateien geprüft)' -f $allScripts.Count)
        }
    }
}

if ($foreignModules.Count -gt 0) {
    Add-Finding 'IOC' 'Medium' ('IIS-Native-Module außerhalb von Windows/Program Files ({0}) - Backdoor-Modul ausschließen' -f $foreignModules.Count) $foreignModules
}

# ---------------------------------------------------------- 2.4 IIS-Logs
Write-Out ''
Write-Out '--- 2.4 IIS-Logs ---' 'White'
if ($SkipLogScan) {
    Write-Out 'übersprungen (-SkipLogScan)' 'DarkGray'
} else {
    $logFiles = New-Object System.Collections.Generic.List[System.IO.FileInfo]
    foreach ($ld in $logDirs) {
        if (-not (Test-Path -LiteralPath $ld)) { continue }
        foreach ($f in (Get-ChildItem -LiteralPath $ld -Recurse -Filter 'u_ex*.log' -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $Since })) {
            if (-not ($logFiles | Where-Object { $_.FullName -eq $f.FullName })) { $logFiles.Add($f) }
        }
    }
    if ($logFiles.Count -eq 0) {
        Add-Finding 'IOC' 'Info' 'Keine IIS-Logs im Auswertezeitraum gefunden (Logging aus, andere Pfade oder keine Zugriffe)'
        $script:Blind.Add('Keine IIS-Logs ausgewertet: Traversal-/IIS2Bleed-Muster konnten nicht geprüft werden.')
    } else {
        $totalMb = [math]::Round((($logFiles | Measure-Object Length -Sum).Sum) / 1MB, 1)
        Write-Out ("{0} Logdatei(en), {1} MB - das kann je nach Größe dauern ..." -f $logFiles.Count, $totalMb) 'DarkGray'

        # Vorfilter: nur Zeilen, die irgendein Muster enthalten, werden weiter zerlegt
        $pre = [regex]::new('(?i)%E2%80%(9C|9D|A8|A9)|%EF%BC%82|[\u201C\u201D\uFF02\u2028\u2029]|\.{3,}|\(\w\([^)\s]*\)\)|WinSxS|o_\w{6}\.txt|_vti_[0-9a-f]{6}\.aspx|~\d|Firefox/3\.6|38\.33\.137\.|149\.104\.83\.63|182\.255\.88\.100|179\.43\.175\.22',
            [System.Text.RegularExpressions.RegexOptions]::Compiled)
        $rxCookieless = [regex]::new('\([A-Za-z]\([^)\s]*\)\)')
        $rxUni = [regex]::new('(?i)%E2%80%(9C|9D|A8|A9)|%EF%BC%82|[\u201C\u201D\uFF02\u2028\u2029]')
        $rxWinSxS = [regex]::new('(?i)WinSxS.*\.aspx')
        $rxOut = [regex]::new('(?i)o_[A-Za-z0-9]{6}\.txt')
        $rxVti = [regex]::new('(?i)_vti_[0-9a-f]{6}\.aspx')
        $rxShort = [regex]::new('(?i)[A-Z0-9_\-]{1,8}~\d(\.[A-Z0-9]{1,3})?')

        $rules = [ordered]@{
            'Cookieless-Token + ".." im Pfad (NemesIIS-Traversal)'       = @{ Sev = 'Critical'; Items = (New-Object System.Collections.Generic.List[string]) }
            'Überlanger Pfad (>=240 Zeichen) mit Punktfolgen'            = @{ Sev = 'Critical'; Items = (New-Object System.Collections.Generic.List[string]) }
            'WinSxS-ASPX-Aufruf'                                         = @{ Sev = 'Critical'; Items = (New-Object System.Collections.Generic.List[string]) }
            'Abruf einer o_<6 Zeichen>.txt-Ausgabedatei'                 = @{ Sev = 'Critical'; Items = (New-Object System.Collections.Generic.List[string]) }
            'Abruf einer _vti_<6 hex>.aspx-Webshell'                     = @{ Sev = 'Critical'; Items = (New-Object System.Collections.Generic.List[string]) }
            'Zugriff von bekannter Angreifer-IP'                         = @{ Sev = 'Critical'; Items = (New-Object System.Collections.Generic.List[string]) }
            'IIS2Bleed-Muster: 404 auf 8.3-Kurzname, danach 206 vom selben Client' = @{ Sev = 'High'; Items = (New-Object System.Collections.Generic.List[string]) }
            'Encodierte Unicode-Anführungszeichen/Zeilentrenner in der URL' = @{ Sev = 'Medium'; Items = (New-Object System.Collections.Generic.List[string]) }
            'Firefox-3.6-User-Agent (bekannter Beacon-UA)'               = @{ Sev = 'Medium'; Items = (New-Object System.Collections.Generic.List[string]) }
        }
        $kCookie = 'Cookieless-Token + ".." im Pfad (NemesIIS-Traversal)'
        $kLong = 'Überlanger Pfad (>=240 Zeichen) mit Punktfolgen'
        $kSxs = 'WinSxS-ASPX-Aufruf'
        $kOut = 'Abruf einer o_<6 Zeichen>.txt-Ausgabedatei'
        $kVti = 'Abruf einer _vti_<6 hex>.aspx-Webshell'
        $kIp = 'Zugriff von bekannter Angreifer-IP'
        $kBleed = 'IIS2Bleed-Muster: 404 auf 8.3-Kurzname, danach 206 vom selben Client'
        $kUni = 'Encodierte Unicode-Anführungszeichen/Zeilentrenner in der URL'
        $kFf = 'Firefox-3.6-User-Agent (bekannter Beacon-UA)'

        $shortIps = New-Object 'System.Collections.Generic.HashSet[string]'
        $scanned = 0
        foreach ($lf in $logFiles) {
            $fields = $null; $iDate = -1; $iTime = -1; $iIp = -1; $iStem = -1; $iQuery = -1; $iStatus = -1; $iUa = -1
            try {
                $fs = [System.IO.File]::Open($lf.FullName, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
                $sr = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8)
            } catch {
                $script:Blind.Add("IIS-Log nicht lesbar: $($lf.FullName)")
                continue
            }
            try {
                while ($null -ne ($line = $sr.ReadLine())) {
                    if ($line.Length -eq 0) { continue }
                    if ($line[0] -eq '#') {
                        if ($line.StartsWith('#Fields:')) {
                            $fields = $line.Substring(9).Split(' ')
                            $iDate = [Array]::IndexOf($fields, 'date'); $iTime = [Array]::IndexOf($fields, 'time')
                            $iIp = [Array]::IndexOf($fields, 'c-ip'); $iStem = [Array]::IndexOf($fields, 'cs-uri-stem')
                            $iQuery = [Array]::IndexOf($fields, 'cs-uri-query'); $iStatus = [Array]::IndexOf($fields, 'sc-status')
                            $iUa = [Array]::IndexOf($fields, 'cs(User-Agent)')
                        }
                        continue
                    }
                    if ($null -eq $fields) { continue }
                    $scanned++
                    $isPre = $pre.IsMatch($line)
                    $is206 = ($shortIps.Count -gt 0) -and ($line.IndexOf(' 206 ') -ge 0)
                    if (-not ($isPre -or $is206)) { continue }
                    $parts = $line.Split(' ')
                    if ($parts.Length -lt $fields.Length) { continue }
                    $ip = if ($iIp -ge 0) { $parts[$iIp] } else { '' }
                    $stem = if ($iStem -ge 0) { $parts[$iStem] } else { '' }
                    $qry = if ($iQuery -ge 0) { $parts[$iQuery] } else { '' }
                    $st = if ($iStatus -ge 0) { $parts[$iStatus] } else { '' }
                    $ua = if ($iUa -ge 0) { $parts[$iUa] } else { '' }
                    $tag = '{0} {1} {2} {3}{4} -> {5}' -f $(if ($iDate -ge 0) { $parts[$iDate] }), $(if ($iTime -ge 0) { $parts[$iTime] }), $ip, $stem, $(if ($qry -and $qry -ne '-') { '?' + $qry } else { '' }), $st
                    if ($tag.Length -gt 300) { $tag = $tag.Substring(0, 300) + '...' }
                    $full = $stem + ' ' + $qry

                    if ($rxCookieless.IsMatch($stem) -and ($stem -match '\.\.' -or $qry -match '\.\.')) { $rules[$kCookie].Items.Add($tag) }
                    if ($stem.Length -ge 240 -and $stem -match '\.{3,}') { $rules[$kLong].Items.Add($tag) }
                    if ($rxWinSxS.IsMatch($stem)) { $rules[$kSxs].Items.Add($tag) }
                    if ($rxOut.IsMatch($stem)) { $rules[$kOut].Items.Add($tag) }
                    if ($rxVti.IsMatch($stem)) { $rules[$kVti].Items.Add($tag) }
                    if ($rxUni.IsMatch($full)) { $rules[$kUni].Items.Add($tag) }
                    if ($ua -match '(?i)Firefox/3\.6') { $rules[$kFf].Items.Add($tag) }
                    if (($BadIps -contains $ip) -or $ip.StartsWith($BadIpPrefix)) { $rules[$kIp].Items.Add($tag) }
                    if ($st -eq '404' -and $rxShort.IsMatch($stem) -and $stem -match '~\d') { [void]$shortIps.Add($ip) }
                    elseif ($st -eq '206' -and $shortIps.Contains($ip)) { $rules[$kBleed].Items.Add($tag) }
                }
            } finally {
                $sr.Dispose(); $fs.Dispose()
            }
        }
        Write-Out ("{0} Logzeilen untersucht" -f $scanned) 'DarkGray'
        $anyLog = $false
        foreach ($k in $rules.Keys) {
            $items = $rules[$k].Items
            if ($items.Count -gt 0) {
                $anyLog = $true
                Add-Finding 'IOC' $rules[$k].Sev ('IIS-Log: {0} ({1} Treffer)' -f $k, $items.Count) $items
            }
        }
        if (-not $anyLog) { Add-Finding 'IOC' 'OK' 'Keine bekannten Angriffsmuster in den IIS-Logs' }
    }
}

# ---------------------------------------------------------- 2.5 Konten
Write-Out ''
Write-Out '--- 2.5 Konten und Gruppen ---' 'White'
try {
    $badUsers = @(Get-LocalUser -ErrorAction Stop | Where-Object { $_.Name -match '^svc_iis[0-9a-fA-F]{6}$' })
    if ($badUsers.Count -gt 0) {
        Add-Finding 'IOC' 'Critical' 'Backdoor-Konto-Muster "svc_iis<6 hex>" gefunden' @($badUsers | ForEach-Object { '{0}  (aktiviert: {1}, letzte Anmeldung: {2})' -f $_.Name, $_.Enabled, $_.LastLogon })
    } else {
        Add-Finding 'IOC' 'OK' 'Kein lokales Konto "svc_iis<6 hex>"'
    }
    foreach ($g in @('Administrators', 'Administratoren', 'Remote Desktop Users', 'Remotedesktopbenutzer')) {
        $mem = @(Get-LocalGroupMember -Group $g -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'svc_iis[0-9a-fA-F]{6}$' })
        if ($mem.Count -gt 0) { Add-Finding 'IOC' 'Critical' ('Backdoor-Konto ist Mitglied von "{0}"' -f $g) @($mem | ForEach-Object { $_.Name }) }
    }
} catch {
    $script:Blind.Add('Lokale Konten nicht prüfbar (Domänencontroller?): ' + $_.Exception.Message)
}
$ev = Get-EventsSafe @{ LogName = 'Security'; Id = 4720; StartTime = $Since } 2000
if ($ev -and $ev.Count -gt 0) {
    Add-Finding 'IOC' 'Medium' ('{0} neu angelegte(s) Konto/Konten im Zeitraum (4720) - auf Plausibilität prüfen' -f $ev.Count) @($ev | ForEach-Object { '{0:yyyy-MM-dd HH:mm} {1} angelegt von {2}' -f $_.TimeCreated, $_.Properties[0].Value, $_.Properties[4].Value })
}
$ev = Get-EventsSafe @{ LogName = 'Security'; Id = 4732; StartTime = $Since } 2000
if ($ev -and $ev.Count -gt 0) {
    $adm = @($ev | Where-Object { [string]$_.Properties[2].Value -match '(?i)Administr' })
    if ($adm.Count -gt 0) {
        Add-Finding 'IOC' 'Medium' ('{0} Aufnahme(n) in die lokale Administratorengruppe im Zeitraum (4732)' -f $adm.Count) @($adm | ForEach-Object { '{0:yyyy-MM-dd HH:mm} {1} hinzugefügt von {2}' -f $_.TimeCreated, $_.Properties[0].Value, $_.Properties[6].Value })
    }
}

# ---------------------------------------------------------- 2.6 Persistenz
Write-Out ''
Write-Out '--- 2.6 Persistenz: Geplante Tasks, Run-Keys, Dienste ---' 'White'
$taskHits = New-Object System.Collections.Generic.List[string]
$taskMed = New-Object System.Collections.Generic.List[string]
$taskRx = [regex]::new('(?i)powershell|pwsh|cmd\.exe|mshta|csc\.exe|wscript|cscript|rundll32|regsvr32|\\Temp\\|\\ProgramData\\|\\Users\\Public')
try {
    foreach ($t in (Get-ScheduledTask -ErrorAction Stop)) {
        if ($t.TaskPath -like '\Microsoft\*') { continue }
        $acts = @($t.Actions | ForEach-Object { ('{0} {1}' -f $_.Execute, $_.Arguments).Trim() })
        $actText = $acts -join ' | '
        $hidden = [bool]$t.Settings.Hidden
        $sys = ($t.Principal.UserId -match '(?i)SYSTEM|S-1-5-18')
        $created = $null
        $tf = Join-Path $env:windir ('System32\Tasks' + $t.TaskPath + $t.TaskName)
        if (Test-Path -LiteralPath $tf) { $created = (Get-Item -LiteralPath $tf -Force).CreationTime }
        $recent = ($created -and $created -ge $Since)
        $line = '{0}{1}  [Konto: {2}; versteckt: {3}; erstellt: {4:yyyy-MM-dd}]  {5}' -f $t.TaskPath, $t.TaskName, $t.Principal.UserId, $hidden, $created, $actText
        if ($taskRx.IsMatch($actText) -and $hidden -and $sys) { $taskHits.Add($line) }
        elseif ($taskRx.IsMatch($actText) -and $recent -and $sys) { $taskHits.Add($line) }
        elseif ($taskRx.IsMatch($actText) -and ($hidden -or $recent)) { $taskMed.Add($line) }
    }
} catch { $script:Blind.Add('Geplante Tasks nicht lesbar: ' + $_.Exception.Message) }
if ($taskHits.Count -gt 0) { Add-Finding 'IOC' 'High' ('Auffällige geplante Tasks außerhalb \Microsoft\ ({0}) - NemesIIS legt einen versteckten täglichen SYSTEM-PowerShell-Task an' -f $taskHits.Count) $taskHits }
if ($taskMed.Count -gt 0) { Add-Finding 'IOC' 'Medium' ('Versteckte oder neue Tasks mit Shell-/Temp-Aufruf (kein SYSTEM) ({0}) - prüfen' -f $taskMed.Count) $taskMed }
if ($taskHits.Count -eq 0 -and $taskMed.Count -eq 0) { Add-Finding 'IOC' 'OK' 'Keine auffälligen geplanten Tasks' }

$runRx = [regex]::new('(?i)winsvc\.exe|\\WinHost\\|winhost\.exe|\\Temp\\|\\ProgramData\\[^\\]+\.exe|powershell|mshta|cmd\.exe\s*/c')
$runHits = New-Object System.Collections.Generic.List[string]
foreach ($rk in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce')) {
    $props = Get-ItemProperty -Path $rk -ErrorAction SilentlyContinue
    if (-not $props) { continue }
    foreach ($pr in $props.PSObject.Properties) {
        if ($pr.Name -like 'PS*') { continue }
        if ($runRx.IsMatch([string]$pr.Value)) { $runHits.Add(('{0}  {1} = {2}' -f $rk, $pr.Name, $pr.Value)) }
    }
}
if ($runHits.Count -gt 0) { Add-Finding 'IOC' 'High' ('Auffällige Autostart-Einträge ({0})' -f $runHits.Count) $runHits }
else { Add-Finding 'IOC' 'OK' 'Keine auffälligen Run-Key-Einträge'}

$svcRx = [regex]::new('(?i)\\ProgramData\\|\\Windows\\Temp\\|\\Users\\|powershell|cmd\.exe|mshta|winsvc|winhost')
$svcHits = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { $_.PathName -and $svcRx.IsMatch($_.PathName) -and $_.PathName -notmatch '(?i)\\ProgramData\\Microsoft\\' } |
        ForEach-Object { '{0} ({1})  {2}  [Konto: {3}]' -f $_.Name, $_.State, $_.PathName, $_.StartName })
if ($svcHits.Count -gt 0) { Add-Finding 'IOC' 'Medium' ('Dienste mit Binary in ProgramData/Temp/Users bzw. Shell-Aufruf ({0}) - prüfen' -f $svcHits.Count) $svcHits }
$ev = Get-EventsSafe @{ LogName = 'System'; Id = 7045; StartTime = $Since } 2000
if ($ev -and $ev.Count -gt 0) {
    $newSvc = @($ev | Where-Object { [string]$_.Properties[1].Value -match $svcRx })
    if ($newSvc.Count -gt 0) {
        Add-Finding 'IOC' 'High' ('Neu installierte Dienste mit auffälligem Pfad im Zeitraum (7045): {0}' -f $newSvc.Count) @($newSvc | ForEach-Object { '{0:yyyy-MM-dd HH:mm} {1}  {2}' -f $_.TimeCreated, $_.Properties[0].Value, $_.Properties[1].Value })
    }
}

# ---------------------------------------------------------- 2.7 Laufzeit: Prozesse, Verbindungen, Pipes
Write-Out ''
Write-Out '--- 2.7 Laufzeit: Prozesse, Netzwerk, Named Pipes ---' 'White'
$procs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)
$procById = @{}
foreach ($p in $procs) { $procById[[int]$p.ProcessId] = $p }
$procHits = New-Object System.Collections.Generic.List[string]
$procMed = New-Object System.Collections.Generic.List[string]
$w3pids = @($procs | Where-Object { $_.Name -eq 'w3wp.exe' } | ForEach-Object { [int]$_.ProcessId })
foreach ($p in $procs) {
    $n = $p.Name.ToLower()
    $path = [string]$p.ExecutablePath
    if ($n -eq 'svchost.exe' -and $path -and $path -notmatch '(?i)^[A-Z]:\\Windows\\(System32|SysWOW64)\\svchost\.exe$') { $procHits.Add(('svchost.exe aus falschem Pfad: {0} (PID {1})' -f $path, $p.ProcessId)) }
    if ($n -eq 'svchost.exe' -and [string]$p.CommandLine -match '(?i)-k\s+wksvc') {
        $par = $procById[[int]$p.ParentProcessId]
        if (-not $par -or $par.Name -ne 'services.exe') { $procHits.Add(('svchost.exe -k wksvc mit unerwartetem Parent {0} (PID {1})' -f $(if ($par) { $par.Name } else { 'unbekannt' }), $p.ProcessId)) }
    }
    if ($BadProcNames -contains $n) { $procHits.Add(('Bekannter Malware-/Tool-Prozessname: {0} (PID {1}, {2})' -f $p.Name, $p.ProcessId, $path)) }
    if ($n -eq 'zoom.exe' -and $path -match '(?i)\\(Temp|ProgramData)\\') { $procHits.Add(('zoom.exe aus Temp/ProgramData (Name wird von der Angriffskette missbraucht): {0} (PID {1})' -f $path, $p.ProcessId)) }
    if ($w3pids -contains [int]$p.ParentProcessId -and ($SuspiciousChildren -contains $n)) { $procHits.Add(('Laufender w3wp.exe-Kindprozess: {0} (PID {1})  {2}' -f $p.Name, $p.ProcessId, $p.CommandLine)) }
    if ($n -eq 'sqlps.exe') { $procHits.Add(('sqlps.exe läuft (Loader bei NemesIIS): PID {0}  {1}' -f $p.ProcessId, $p.CommandLine)) }
    if ($path -match '(?i)\\Windows\\Temp\\') { $procMed.Add(('Prozess läuft aus Windows\Temp: {0} (PID {1})' -f $path, $p.ProcessId)) }
}
if ($procHits.Count -gt 0) { Add-Finding 'IOC' 'Critical' ('Auffällige laufende Prozesse ({0})' -f $procHits.Count) $procHits }
if ($procMed.Count -gt 0) { Add-Finding 'IOC' 'Medium' ('Prozesse aus Windows\Temp ({0}) - Installer sind harmlos, sonst prüfen' -f $procMed.Count) $procMed }
if ($procHits.Count -eq 0 -and $procMed.Count -eq 0) { Add-Finding 'IOC' 'OK' 'Keine auffälligen laufenden Prozesse' }

$netHits = New-Object System.Collections.Generic.List[string]
$netMed = New-Object System.Collections.Generic.List[string]
try {
    $conns = @(Get-NetTCPConnection -ErrorAction Stop | Where-Object { $_.State -in 'Established', 'SynSent', 'CloseWait' })
    foreach ($c in $conns) {
        $ra = [string]$c.RemoteAddress
        if ($ra -in @('127.0.0.1', '::1', '0.0.0.0', '::')) { continue }
        $pn = if ($procById.ContainsKey([int]$c.OwningProcess)) { $procById[[int]$c.OwningProcess].Name } else { 'PID ' + $c.OwningProcess }
        $isBadIp = ($BadIps -contains $ra) -or $ra.StartsWith($BadIpPrefix)
        $lvl = $null; $weak = $false
        if ($isBadIp) { $lvl = 'BEKANNTE-IP' }
        elseif ($c.RemotePort -eq 4999 -and $pn -match '(?i)powershell|pwsh') { $lvl = 'PowerShell->4999' }
        elseif ($c.RemotePort -eq 21053) { $lvl = 'Port 21053' }
        elseif ($pn -match '(?i)^werfault' ) { $lvl = 'werfault.exe mit Außenverbindung (bei NemesIIS als Beacon beobachtet, selten auch legitim)'; $weak = $true }
        if ($lvl) {
            $row = '[{0}] {1} {2}:{3} -> {4}:{5} ({6})' -f $lvl, $pn, $c.LocalAddress, $c.LocalPort, $ra, $c.RemotePort, $c.State
            if ($weak) { $netMed.Add($row) } else { $netHits.Add($row) }
        }
    }
} catch { $script:Blind.Add('Netzwerkverbindungen nicht lesbar: ' + $_.Exception.Message) }
if ($netHits.Count -gt 0) { Add-Finding 'IOC' 'Critical' ('Verbindungen mit bekannten Indikatoren ({0})' -f $netHits.Count) $netHits }
if ($netMed.Count -gt 0) { Add-Finding 'IOC' 'Medium' ('Verdächtige Verbindungen ({0})' -f $netMed.Count) $netMed }
if ($netHits.Count -eq 0 -and $netMed.Count -eq 0) { Add-Finding 'IOC' 'OK' 'Keine Verbindungen zu bekannten IPs/Ports (nur Momentaufnahme)' }

try {
    $dnsAll = @(Get-DnsClientCache -ErrorAction Stop)
    $dnsHigh = @($dnsAll | Where-Object { $_.Entry -match '(?i)kaquanhao' } | ForEach-Object { '{0} -> {1}' -f $_.Entry, $_.Data } | Select-Object -Unique)
    $dnsMed = @($dnsAll | Where-Object { $_.Entry -match '(?i)(^|\.)filebin\.net$' } | ForEach-Object { '{0} -> {1}' -f $_.Entry, $_.Data } | Select-Object -Unique)
    if ($dnsHigh.Count -gt 0) { Add-Finding 'IOC' 'High' 'DNS-Cache enthält Download-Host aus Angriffsbericht (kaquanhao ... aliyuncs.com, NukeRAT)' $dnsHigh }
    if ($dnsMed.Count -gt 0) { Add-Finding 'IOC' 'Medium' 'DNS-Cache enthält filebin.net (Exfiltrations-/Staging-Dienst in den Angriffen; auf Servern unüblich)' $dnsMed }
} catch { }

try {
    $pipes = [System.IO.Directory]::GetFiles('\\.\pipe\')
    $bad = @($pipes | Where-Object { $_ -match '(?i)[0-9a-f]{32}\\pipe\\spoolss' })
    if ($bad.Count -gt 0) { Add-Finding 'IOC' 'Critical' 'Named Pipe im GodPotato-Muster (<32 hex>\pipe\spoolss) - Privilege-Escalation-Tool aktiv' $bad }
    else { Add-Finding 'IOC' 'OK' 'Keine Named Pipe im GodPotato-Muster' }
} catch { }

# ---------------------------------------------------------- 2.8 Defender / Systemstabilität
Write-Out ''
Write-Out '--- 2.8 Defender und Systemereignisse ---' 'White'
if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        if (-not $mp.RealTimeProtectionEnabled -or -not $mp.AntivirusEnabled) {
            Add-Finding 'IOC' 'High' ('Defender-Echtzeitschutz ist AUS (RealTime: {0}, Antivirus: {1}) - AV-Killer sind Teil der Angriffskette' -f $mp.RealTimeProtectionEnabled, $mp.AntivirusEnabled)
        } else {
            Add-Finding 'IOC' 'OK' ('Defender-Echtzeitschutz aktiv (Tamper Protection: {0})' -f $mp.IsTamperProtected)
        }
        $pref = Get-MpPreference -ErrorAction Stop
        $ex = @()
        foreach ($e in @($pref.ExclusionPath) + @($pref.ExclusionProcess)) {
            if ($e -and $e -match '(?i)\\Temp|ProgramData|\\Windows\\|inetpub|\\w3wp|powershell|\.aspx|\*') { $ex += $e }
        }
        if ($ex.Count -gt 0) { Add-Finding 'IOC' 'Medium' ('Defender-Ausnahmen in sensiblen Pfaden ({0}) - auf Legitimität prüfen' -f $ex.Count) $ex }
        $det = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -ge $Since })
        if ($det.Count -gt 0) {
            $names = @()
            foreach ($d in $det) {
                $tn = try { (Get-MpThreat -ThreatID $d.ThreatID -ErrorAction Stop).ThreatName } catch { 'ThreatID ' + $d.ThreatID }
                $names += ('{0:yyyy-MM-dd HH:mm} {1}  {2}' -f $d.InitialDetectionTime, $tn, (($d.Resources | Select-Object -First 2) -join '; '))
            }
            $sev = if ($names -match '(?i)web ?shell|cobalt|potato|mimikatz|ransom|\brat\b|backdoor|aspx|hacktool|trojan') { 'High' } else { 'Medium' }
            Add-Finding 'IOC' $sev ('Defender-Erkennungen im Zeitraum ({0})' -f $det.Count) $names
        }
    } catch { $script:Blind.Add('Defender-Status nicht lesbar: ' + $_.Exception.Message) }
} else {
    $script:Blind.Add('Defender-Cmdlets nicht vorhanden (Drittanbieter-AV?): Erkennungen dort selbst prüfen.')
}
$ev = Get-EventsSafe @{ LogName = 'System'; Id = 1001; ProviderName = 'Microsoft-Windows-WER-SystemErrorReporting'; StartTime = $Since } 500
if ($ev -and $ev.Count -gt 0) {
    $bc = @($ev | Where-Object { $_.Message -match '(?i)0x0+3b\b' })
    if ($bc.Count -gt 0) { Add-Finding 'IOC' 'Low' ('Bugcheck 0x3B (SYSTEM_SERVICE_EXCEPTION) im Zeitraum: {0}x - kann bei IIS2Bleed-Fehlversuchen auftreten (auch andere Ursachen möglich)' -f $bc.Count) @($bc | ForEach-Object { '{0:yyyy-MM-dd HH:mm}' -f $_.TimeCreated }) }
}

# ======================================================================================
# ZUSAMMENFASSUNG
# ======================================================================================
Write-Section 'ZUSAMMENFASSUNG'
Write-Out ''
Write-Out 'Patch-Stand:' 'White'
foreach ($c in $script:Cves.Values) {
    $col = switch ($c.Status) {
        'VULNERABLE' { 'Red' }
        'UNKNOWN' { 'Yellow' }
        'LIKELY_PATCHED' { 'Yellow' }
        'MITIGATED' { 'Yellow' }
        default { 'Green' }
    }
    Write-Out ('  {0,-16} {1,-16} {2,-15} {3}' -f $c.Cve, $c.Name, $c.Status, $c.Reason) $col
}

$iocCrit = @($script:Findings | Where-Object { $_.Category -eq 'IOC' -and $_.Severity -in 'Critical' })
$iocHigh = @($script:Findings | Where-Object { $_.Category -eq 'IOC' -and $_.Severity -eq 'High' })
$iocMed = @($script:Findings | Where-Object { $_.Category -eq 'IOC' -and $_.Severity -eq 'Medium' })
$vuln = @($script:Cves.Values | Where-Object { $_.Status -in 'VULNERABLE', 'UNKNOWN' })

Write-Out ''
Write-Out 'Kompromittierung:' 'White'
$exit = 0
if ($iocCrit.Count -gt 0 -or $iocHigh.Count -gt 0) {
    $exit = 2
    Write-Out ('  INDIKATOREN GEFUNDEN: {0} kritisch, {1} hoch, {2} mittel. Host als kompromittiert behandeln, bis das Gegenteil bewiesen ist.' -f $iocCrit.Count, $iocHigh.Count, $iocMed.Count) 'Red'
    Write-Out '  Empfohlen: Host vom Netz trennen (nicht ausschalten, wegen Speicher-Forensik), Logs/Images sichern, dann erst patchen.' 'Red'
    Write-Out '  Danach: MachineKeys, Connection-Strings, API-Keys und alle Secrets aus web.config/appsettings rotieren;' 'Red'
    Write-Out '          Backdoor-Konten und Persistenz entfernen; Lateral Movement prüfen (Dienstkonten, SQL xp_cmdshell, AD).' 'Red'
} else {
    Write-Out ('  Keine harten Indikatoren gefunden ({0} mittel zu prüfen).' -f $iocMed.Count) 'Green'
}
if ($script:Blind.Count -gt 0) {
    Write-Out ''
    Write-Out 'Blinde Flecken (eingeschränkte Aussagekraft):' 'Yellow'
    foreach ($b in $script:Blind) { Write-Out ('  - {0}' -f $b) 'Yellow' }
}
if ($vuln.Count -gt 0 -and $exit -eq 0) { $exit = 1 }
if ($vuln.Count -gt 0) {
    Write-Out ''
    Write-Out 'Nächste Schritte Patchen: Dezember-.NET-Update (08.12.), Windows-Update inkl. Out-of-Band (10.12.) einspielen, Server NEU STARTEN.' 'Yellow'
    Write-Out 'Fehlt ein Patch (z. B. Server 2012/R2): Host isolieren, ASP.NET entfernen, HTTP/2+3 in HTTP.sys abschalten (EnableHttp2Tls/EnableHttp2Cleartext/EnableHttp3 = 0, Neustart).' 'Yellow'
}
Write-Out ''
Write-Out 'Hinweis: Hashes und vollständige IP-/Domain-Listen stehen in den Advisories (Talos, Bitdefender). Dieses Skript prüft nur Muster, keine Hashes.' 'DarkGray'

# --------------------------------------------------------------------------------------
# Report schreiben
# --------------------------------------------------------------------------------------
try {
    if (-not (Test-Path -LiteralPath $OutputPath)) { New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null }
    $base = Join-Path $OutputPath ("IIS-CVE-Scan_{0}_{1}" -f $HostName, $Stamp)
    $script:Lines | Set-Content -LiteralPath ($base + '.txt') -Encoding UTF8
    [pscustomobject]@{
        ScriptVersion = $ScriptVersion
        Host          = $HostName
        Timestamp     = (Get-Date).ToString('s')
        OS            = ('{0} ({1}.{2})' -f $osLabel, $osBuild, $osUbr)
        DaysScanned   = $Days
        ExitCode      = $exit
        Cves          = @($script:Cves.Values)
        Findings      = @($script:Findings)
        BlindSpots    = @($script:Blind)
    } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath ($base + '.json') -Encoding UTF8
    Write-Out ('Report: {0}.txt / .json' -f $base) 'Cyan'
} catch {
    Write-Host ('Report konnte nicht geschrieben werden: {0}' -f $_.Exception.Message) -ForegroundColor Yellow
}

exit $exit
