[CmdletBinding()]
param(
    [string]$OutputPath,
    [switch]$AsJson,
    [switch]$SkipIisConfig,
    [string[]]$KbList = @(
        'KB5137282','KB5137284','KB5137287','KB5137289','KB5137290',
        'KB5137295','KB5134786','KB5137299','KB5137297','KB5138063',
        'KB5137286','KB5137285','KB5137288'
    )
)

$ErrorActionPreference = 'Continue'

function Get-OsDetails {
    $cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
    [pscustomobject]@{
        ProductName    = $cv.ProductName
        Edition        = $cv.EditionID
        DisplayVersion = $cv.DisplayVersion
        CurrentBuild   = $cv.CurrentBuildNumber
        UBR            = $cv.UBR
        FullBuild      = $(if ($null -ne $cv.UBR) { "$($cv.CurrentBuildNumber).$($cv.UBR)" } else { [string]$cv.CurrentBuildNumber })
    }
}

function Get-DotNetInventory {
    $root = 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP'
    $branches = @('v2.0.50727','v3.5','v4\Full','v4\Client')
    $items = foreach ($branch in $branches) {
        $key = Join-Path $root $branch
        $props = Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue
        if ($null -ne $props -and $null -ne $props.Version) {
            [pscustomobject]@{
                Branch  = $branch
                Version = [string]$props.Version
                Release = $props.Release
                SP      = $props.SP
            }
        }
    }
    @($items)
}

function Get-PatchState {
    param([string[]]$Kbs)
    $hotfix = @(Get-HotFix -ErrorAction SilentlyContinue | Select-Object HotFixID, InstalledOn, Description)
    $installedIds = @($hotfix | ForEach-Object { $_.HotFixID })
    $matched = @($Kbs | Where-Object { $installedIds -contains $_ })
    [pscustomobject]@{
        HotfixCount  = $hotfix.Count
        MatchedKbs   = $matched
        RecentHotfix = @($hotfix | Sort-Object InstalledOn -Descending | Select-Object -First 15)
    }
}

function Get-AspNetFeatures {
    $pattern = '^(IIS-ASPNET|IIS-NetFxExtensibility|IIS-NetFxExtensibility45|IIS-ASP|IIS-ISAPIExtensions|IIS-ISAPIFilter|WAS-NetFxEnvironment|NetFx3|NetFx4-AdvSrvs|NET-Framework-45-ASPNET|NET-Framework-Features|NET-Framework-Core|Web-Asp-Net|Web-Asp-Net45|Web-Net-Ext|Web-Net-Ext45)$'
    $result = @()
    $optional = Get-WindowsOptionalFeature -Online -ErrorAction SilentlyContinue
    if ($optional) {
        $result += @($optional | Where-Object { $_.FeatureName -match $pattern } |
            ForEach-Object { [pscustomobject]@{ Name = $_.FeatureName; State = [string]$_.State } })
    }
    if ($result.Count -eq 0) {
        $server = Get-WindowsFeature -ErrorAction SilentlyContinue
        if ($server) {
            $result += @($server | Where-Object { $_.Name -match $pattern } |
                ForEach-Object { [pscustomobject]@{ Name = $_.Name; State = $(if ($_.Installed) { 'Enabled' } else { 'Disabled' }) } })
        }
    }
    @($result)
}

function Get-IisState {
    $svc = Get-Service -Name W3SVC -ErrorAction SilentlyContinue
    $wwwroot = Join-Path $env:SystemDrive 'inetpub\wwwroot'
    $logs = Join-Path $env:SystemDrive 'inetpub\logs\LogFiles'
    [pscustomobject]@{
        ServicePresent = ($null -ne $svc)
        ServiceStatus  = $(if ($svc) { [string]$svc.Status } else { 'NotInstalled' })
        WwwRootExists  = (Test-Path -LiteralPath $wwwroot)
        LogsPath       = $logs
        W3cLoggingPath = $(if (Test-Path -LiteralPath $logs) { $logs } else { $null })
    }
}

function Get-ConfigText {
    param([string]$Path)
    try { return (Get-Content -LiteralPath $Path -Raw -ErrorAction Stop) } catch { return $null }
}

function Get-AspxHandlers {
    param([string]$Text, [string]$Source)
    $found = @()
    if ([string]::IsNullOrEmpty($Text)) { return $found }
    foreach ($m in [regex]::Matches($Text, '<add\s+[^>]*>', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)) {
        $tag = $m.Value
        if ($tag -match 'path="\*\.aspx"') {
            $name = 'unknown'
            $nm = [regex]::Match($tag, 'name="([^"]+)"')
            if ($nm.Success) { $name = $nm.Groups[1].Value }
            $pre = ''
            $pm = [regex]::Match($tag, 'preCondition="([^"]+)"')
            if ($pm.Success) { $pre = $pm.Groups[1].Value }
            $found += [pscustomobject]@{ Name = $name; PreCondition = $pre; Source = $Source }
        }
    }
    @($found)
}

function Get-IisConfigSignals {
    $ahcPath = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
    $signals = [pscustomobject]@{
        ApplicationHostConfig  = $ahcPath
        ConfigPresent          = (Test-Path -LiteralPath $ahcPath)
        AspxHandlers           = @()
        TargetFrameworks       = @()
        LegacySwitchEnabled    = $false
        LegacySwitchLocations  = @()
        ScannedFiles           = @()
        ScanErrors             = @()
    }
    if (-not $signals.ConfigPresent) { return $signals }

    $ahc = Get-ConfigText -Path $ahcPath
    if ($null -eq $ahc) {
        $signals.ScanErrors += "Unable to read $ahcPath"
        return $signals
    }

    $signals.AspxHandlers += @(Get-AspxHandlers -Text $ahc -Source $ahcPath)

    $configFiles = @($ahcPath)
    $machine = Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\Config\machine.config'
    if (-not (Test-Path -LiteralPath $machine)) {
        $machine = Join-Path $env:windir 'Microsoft.NET\Framework\v4.0.30319\Config\machine.config'
    }
    if (Test-Path -LiteralPath $machine) { $configFiles += $machine }

    foreach ($vd in [regex]::Matches($ahc, '<virtualDirectory\s+[^>]*physicalPath="([^"]+)"', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)) {
        $phys = [Environment]::ExpandEnvironmentVariables($vd.Groups[1].Value)
        if ($phys -and ($phys -notmatch '%')) {
            $wc = Join-Path $phys 'web.config'
            if (Test-Path -LiteralPath $wc) { $configFiles += $wc }
        }
    }

    $configFiles = @($configFiles | Select-Object -Unique)
    $signals.ScannedFiles = $configFiles

    foreach ($cfg in $configFiles) {
        $text = Get-ConfigText -Path $cfg
        if ($null -eq $text) { continue }

        foreach ($tf in [regex]::Matches($text, 'targetFramework="([^"]+)"', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)) {
            $signals.TargetFrameworks += [pscustomobject]@{ File = $cfg; Value = $tf.Groups[1].Value }
        }

        if ($cfg -ne $ahcPath) {
            $signals.AspxHandlers += @(Get-AspxHandlers -Text $text -Source $cfg)
        }

        $switchOn = $false
        if ($text -match 'UseLegacySuspiciousPhysicalPathCheck\s*=\s*true') { $switchOn = $true }
        if ($text -match 'UseLegacySuspiciousPhysicalPathCheck"\s+value="(true|1|True)"') { $switchOn = $true }
        if ($switchOn) {
            $signals.LegacySwitchEnabled = $true
            $signals.LegacySwitchLocations += $cfg
        }
    }

    $signals.AspxHandlers = @($signals.AspxHandlers)
    $signals.TargetFrameworks = @($signals.TargetFrameworks | Select-Object -Unique)
    $signals
}

function Get-CarrierPageInfo {
    $sxs = Join-Path $env:windir 'WinSxS'
    $found = @()
    if (Test-Path -LiteralPath $sxs) {
        $dirs = Get-ChildItem -LiteralPath $sxs -Directory -Filter '*aspnet_webadmin_b03f5f7f11d50a3a*' -ErrorAction SilentlyContinue
        foreach ($d in $dirs) {
            $page = Join-Path $d.FullName 'default.aspx'
            $found += [pscustomobject]@{
                Directory        = $d.FullName
                DefaultAspxExists = (Test-Path -LiteralPath $page)
            }
        }
    }
    @($found)
}

function Write-Section {
    param([string]$Title)
    Write-Host ''
    Write-Host "== $Title ==" -ForegroundColor Cyan
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

Write-Host 'NemesIIS (CVE-2026-142748) local exposure audit' -ForegroundColor White
Write-Host 'Read-only on-host checks. No crafted requests, no network traffic, no exploit payload.' -ForegroundColor DarkGray
if (-not $isAdmin) {
    Write-Host 'WARNING: not elevated. Feature enumeration and some config reads may be incomplete.' -ForegroundColor Yellow
}

Write-Section 'Operating system'
$os = Get-OsDetails
Write-Host ("  {0} ({1}) {2}" -f $os.ProductName, $os.Edition, $os.DisplayVersion)
Write-Host ("  Build: {0}" -f $os.FullBuild)

Write-Section '.NET Framework inventory'
$dotnet = Get-DotNetInventory
if ($dotnet.Count -eq 0) {
    Write-Host '  No NDP registry entries found.' -ForegroundColor Yellow
} else {
    foreach ($d in $dotnet) {
        Write-Host ("  {0,-10} Version={1,-18} Release={2}" -f $d.Branch, $d.Version, $d.Release)
    }
}

Write-Section 'December 2026 .NET Framework update'
$patch = Get-PatchState -Kbs $KbList
Write-Host ("  Installed hotfixes visible: {0}" -f $patch.HotfixCount)
if ($patch.MatchedKbs.Count -gt 0) {
    Write-Host ("  MATCHING UPDATE(S): {0}" -f ($patch.MatchedKbs -join ', ')) -ForegroundColor Green
    $patchState = 'Patched'
} else {
    Write-Host '  No matching NemesIIS .NET Framework KB detected via Get-HotFix.' -ForegroundColor Yellow
    Write-Host '  This does NOT prove the host is vulnerable; .NET updates can be hidden from Get-HotFix.' -ForegroundColor DarkGray
    $patchState = 'NotConfirmed'
}
foreach ($h in $patch.RecentHotfix) {
    Write-Host ("    {0,-12} {1}" -f $h.HotFixID, $h.InstalledOn)
}

Write-Section 'IIS and classic ASP.NET'
$iis = Get-IisState
$features = Get-AspNetFeatures
Write-Host ("  W3SVC service: {0}" -f $iis.ServiceStatus)
Write-Host ("  wwwroot present: {0}" -f $iis.WwwRootExists)
Write-Host ("  W3C logs present: {0}" -f ($null -ne $iis.W3cLoggingPath))
if ($features.Count -eq 0) {
    Write-Host '  No ASP.NET / .NET Extensibility features found (or feature API unavailable).' -ForegroundColor Yellow
} else {
    foreach ($f in $features) {
        $color = if ($f.State -eq 'Enabled') { 'Green' } else { 'DarkGray' }
        Write-Host ("  {0,-32} {1}" -f $f.Name, $f.State) -ForegroundColor $color
    }
}

$configSignals = $null
if (-not $SkipIisConfig) {
    Write-Section 'IIS handler mappings and path-handling config'
    $configSignals = Get-IisConfigSignals
    if (-not $configSignals.ConfigPresent) {
        Write-Host '  applicationHost.config not found (IIS may not be installed).'
    } else {
        $aspx = @($configSignals.AspxHandlers)
        Write-Host ("  .aspx handler mappings found: {0}" -f $aspx.Count)
        foreach ($h in $aspx) {
            Write-Host ("    {0,-42} preCondition={1}" -f $h.Name, $(if ($h.PreCondition) { $h.PreCondition } else { '-' }))
        }
        $tfs = @($configSignals.TargetFrameworks)
        Write-Host ("  targetFramework declarations: {0}" -f $tfs.Count)
        foreach ($t in $tfs) {
            Write-Host ("    {0} => {1}" -f $t.Value, $t.File)
        }
        if ($configSignals.LegacySwitchEnabled) {
            Write-Host '  LEGACY PATH-CHECK OPT-OUT IS ENABLED (host behaves as vulnerable even if patched).' -ForegroundColor Red
            foreach ($loc in $configSignals.LegacySwitchLocations) { Write-Host ("    {0}" -f $loc) }
        } else {
            Write-Host '  Legacy path-check opt-out not detected.' -ForegroundColor Green
        }
        foreach ($e in $configSignals.ScanErrors) { Write-Host ("  scan error: {0}" -f $e) -ForegroundColor Yellow }
    }
}

Write-Section 'Stock carrier page (informational)'
$carrier = Get-CarrierPageInfo
if ($carrier.Count -eq 0) {
    Write-Host '  No aspnet_webadmin WinSxS carrier found.'
} else {
    foreach ($c in $carrier) {
        Write-Host ("  {0} default.aspx={1}" -f $c.Directory, $c.DefaultAspxExists)
    }
    Write-Host '  Presence of the carrier alone is not exploitation; it only matters if classic ASP.NET is reachable.' -ForegroundColor DarkGray
}

$aspNetReachable = $false
if ($iis.ServicePresent) {
    $featureReachable = @($features | Where-Object { $_.State -eq 'Enabled' -and $_.Name -match 'ASPNET|NetFxExtensibility|NET-Framework-45-ASPNET|Web-Asp-Net|Web-Net-Ext' }).Count -gt 0
    $handlerReachable = $false
    if ($null -ne $configSignals -and @($configSignals.AspxHandlers).Count -gt 0) { $handlerReachable = $true }
    $aspNetReachable = ($featureReachable -or $handlerReachable)
}

Write-Section 'Verdict'
$exposure = 'Unknown'
$reason = 'Insufficient data to classify.'

if (-not $iis.ServicePresent) {
    $exposure = 'NotExposed'
    $reason = 'IIS (W3SVC) is not installed.'
} elseif (-not $aspNetReachable) {
    $exposure = 'NotExposed'
    $reason = 'IIS is present but classic ASP.NET / .aspx handlers are not enabled.'
} elseif ($null -ne $configSignals -and $configSignals.LegacySwitchEnabled) {
    $exposure = 'Exposed'
    $reason = 'Classic ASP.NET reachable and the legacy path-check opt-out re-enables the vulnerable behavior.'
} elseif ($patchState -eq 'Patched') {
    $exposure = 'NotExposed'
    $reason = 'Classic ASP.NET reachable but the December 2026 .NET Framework update is present; chain is blocked at the path check.'
} else {
    $exposure = 'ExposedOrUnverified'
    $reason = 'Classic ASP.NET is reachable and the December 2026 .NET Framework update was not detected. Treat as exposed until patch level is confirmed.'
}

$color = switch ($exposure) {
    'NotExposed'         { 'Green' }
    'Exposed'            { 'Red' }
    'ExposedOrUnverified' { 'Yellow' }
    default              { 'Yellow' }
}
Write-Host ("  Exposure: {0}" -f $exposure) -ForegroundColor $color
Write-Host ("  Reason:   {0}" -f $reason)

$recommendation = if ($exposure -eq 'NotExposed') {
    'No action required for this CVE, but keep the host patched and re-run after configuration changes.'
} else {
    'Install the December 2026 .NET Framework security update, disable unused classic ASP.NET, and remove the legacy path-check opt-out if present.'
}
Write-Host ("  Action:   {0}" -f $recommendation)

$report = [pscustomobject]@{
    Tool              = 'Get-NemesIISExposure'
    ToolVersion       = '1.0'
    GeneratedUtc      = (Get-Date).ToUniversalTime().ToString('o')
    Elevated          = $isAdmin
    OperatingSystem   = $os
    DotNetFramework   = $dotnet
    PatchState        = $patchState
    MatchedKbs        = $patch.MatchedKbs
    Iis               = $iis
    AspNetFeatures    = $features
    AspNetReachable   = $aspNetReachable
    IisConfigSignals  = $configSignals
    CarrierPage       = $carrier
    Exposure          = $exposure
    Reason            = $reason
    Recommendation    = $recommendation
}

if ($AsJson -or $OutputPath) {
    $json = $report | ConvertTo-Json -Depth 8
    if ($OutputPath) {
        $json | Set-Content -LiteralPath $OutputPath -Encoding UTF8
        Write-Host ''
        Write-Host ("Report written to {0}" -f $OutputPath) -ForegroundColor Cyan
    }
    if ($AsJson) { Write-Output $json }
} else {
    Write-Output $report
}
