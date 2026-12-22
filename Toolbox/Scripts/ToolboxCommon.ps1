# ToolboxCommon.ps1 - shared, read-only detection functions for the Offline Security Toolbox.
# Dot-sourced by the other scripts. Compatible with Windows PowerShell 4.0+ (Server 2012 R2 and later).
# Nothing in this file changes the system.

$script:ToolboxRoot = Split-Path -Parent $PSScriptRoot
$script:DataRoot    = Join-Path $env:ProgramData 'OfflineSecurityToolbox'

function Get-ToolboxConfig {
    $p = Join-Path $PSScriptRoot 'packages.json'
    if (-not (Test-Path $p)) { throw "packages.json not found next to the scripts ($p)." }
    Get-Content $p -Raw | ConvertFrom-Json
}

function Get-ToolboxManifest {
    # manifest.json is written by Build-Toolbox.ps1: one entry per Microsoft file on the media, with SHA-256.
    $p = Join-Path $PSScriptRoot 'manifest.json'
    if (-not (Test-Path $p)) { return @() }
    @(Get-Content $p -Raw | ConvertFrom-Json)
}

function Get-MediaScope {
    # media.json exists only on a single-OS ISO (Build-PerOSIso.ps1): which OS keys this media carries packages for.
    $p = Join-Path $PSScriptRoot 'media.json'
    if (-not (Test-Path $p)) { return $null }
    Get-Content $p -Raw | ConvertFrom-Json
}

function Write-ToolboxLog {
    param([string]$Message, [string]$Level = 'INFO', [string]$LogFile)
    $line = '{0:yyyy-MM-dd HH:mm:ss} [{1}] {2}' -f (Get-Date), $Level, $Message
    $color = switch ($Level) { 'ERROR' { 'Red' } 'WARN' { 'Yellow' } 'OK' { 'Green' } 'STEP' { 'Cyan' } default { 'Gray' } }
    Write-Host $line -ForegroundColor $color
    if ($LogFile) { Add-Content -Path $LogFile -Value $line }
}

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-ToolboxOS {
    $cv  = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $os  = Get-WmiObject Win32_OperatingSystem
    $build = [int]$cv.CurrentBuildNumber
    $ubr = 0; if ($cv.UBR -ne $null) { $ubr = [int]$cv.UBR }
    $isServer = ($os.ProductType -ne 1)
    $arch = if ([Environment]::Is64BitOperatingSystem) { if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64' -or $env:PROCESSOR_ARCHITEW6432 -eq 'ARM64') { 'arm64' } else { 'x64' } } else { 'x86' }
    $key = $null
    if ($isServer) {
        switch ($build) { 9200 { $key = 'WS2012' } 9600 { $key = 'WS2012R2' } 14393 { $key = 'WS2016' } 17763 { $key = 'WS2019' } 20348 { $key = 'WS2022' } 26100 { $key = 'WS2025' } }
    } else {
        switch ($build) { 19044 { $key = 'W10-21H2' } 19045 { $key = 'W10-22H2' } 26100 { $key = 'W11-24H2' } 26200 { $key = 'W11-25H2' } 26300 { $key = 'W11-26H2' } 28000 { $key = 'W11-26H1' } }
    }
    $core = $false
    if ($cv.InstallationType -eq 'Server Core') { $core = $true }
    New-Object psobject -Property ([ordered]@{
        ComputerName = $env:COMPUTERNAME
        Caption      = $os.Caption
        ToolboxKey   = $key
        IsServer     = $isServer
        ServerCore   = $core
        Architecture = $arch
        Build        = $build
        UBR          = $ubr
        FullBuild    = "10.0.$build.$ubr"
        DisplayVersion = $cv.DisplayVersion
        LastBoot     = $os.ConvertToDateTime($os.LastBootUpTime)
    })
}

function Get-FileVersionSafe([string]$Path) {
    if (-not (Test-Path $Path)) { return $null }
    $vi = (Get-Item $Path).VersionInfo
    New-Object Version ($vi.FileMajorPart, $vi.FileMinorPart, $vi.FileBuildPart, $vi.FilePrivatePart)
}

function Get-DotNetInfo {
    # .NET Framework 4.x level from the Release key; patch level from the highest file version of core ASP.NET/CLR files
    # (the fixed builds Microsoft publishes for CVE-2026-142748 are these file versions, e.g. 4.8.4813.0).
    $full = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue
    $rel = 0; if ($full -and $full.Release) { $rel = [int]$full.Release }
    $family = $null
    if ($rel -ge 533320) { $family = '4.8.1' } elseif ($rel -ge 528040) { $family = '4.8' } elseif ($rel -ge 461808) { $family = '4.7.2' }
    elseif ($rel -ge 461308) { $family = '4.7.1' } elseif ($rel -ge 460798) { $family = '4.7' } elseif ($rel -ge 394802) { $family = '4.6.2' } elseif ($rel -gt 0) { $family = '4.x (<4.6.2)' }
    $n35 = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5' -ErrorAction SilentlyContinue
    $has35 = ($n35 -and $n35.Install -eq 1)
    $fw = if (Test-Path "$env:windir\Microsoft.NET\Framework64") { "$env:windir\Microsoft.NET\Framework64" } else { "$env:windir\Microsoft.NET\Framework" }
    $v4 = $null
    foreach ($f in 'System.Web.dll', 'mscorlib.dll', 'clr.dll', 'System.dll') { $v = Get-FileVersionSafe "$fw\v4.0.30319\$f"; if ($v -and (-not $v4 -or $v -gt $v4)) { $v4 = $v } }
    $v2 = $null
    if ($has35) { foreach ($f in 'System.Web.dll', 'mscorwks.dll', 'mscorlib.dll') { $v = Get-FileVersionSafe "$fw\v2.0.50727\$f"; if ($v -and (-not $v2 -or $v -gt $v2)) { $v2 = $v } } }
    $list = @(); if ($has35) { $list += '3.5' }; if ($family) { $list += $family }
    New-Object psobject -Property ([ordered]@{
        Release        = $rel
        V4Family       = $family
        Has35          = $has35
        V4FileBuild    = $v4
        V35FileBuild   = $v2
        Summary        = ($list -join ', ')
    })
}

function Get-IISInfo {
    # Read-only: IIS presence, version, ASP.NET 4.x registration, sites, and web.config files using Forms auth / URL authorization.
    $inet = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\InetStp' -ErrorAction SilentlyContinue
    $svc  = Get-Service W3SVC -ErrorAction SilentlyContinue
    $installed = [bool]($inet -and $inet.MajorVersion)
    $aspnet = $false
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\InetStp\Components') {
        $c = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\InetStp\Components' -ErrorAction SilentlyContinue
        if ($c -and ($c.ASPNET45 -eq 1 -or $c.NetFxExtensibility45 -eq 1 -or $c.ASPNET -eq 1)) { $aspnet = $true }
    }
    $sites = @(); $forms = @()
    $appHost = "$env:windir\System32\inetsrv\config\applicationHost.config"
    if ($installed -and (Test-Path $appHost)) {
        try {
            [xml]$ah = Get-Content $appHost -Raw
            foreach ($s in $ah.configuration.'system.applicationHost'.sites.site) {
                $bind = @($s.bindings.binding | ForEach-Object { '{0}/{1}' -f $_.protocol, $_.bindingInformation }) -join ' '
                $paths = @()
                foreach ($a in $s.application) { foreach ($vd in $a.virtualDirectory) { if ($vd.path -eq '/') { $paths += [Environment]::ExpandEnvironmentVariables($vd.physicalPath) } } }
                $sites += New-Object psobject -Property ([ordered]@{ Name = $s.name; Bindings = $bind; Paths = ($paths -join ';') })
                foreach ($p in $paths) {
                    if (-not (Test-Path $p)) { continue }
                    foreach ($wc in @(Get-ChildItem -Path $p -Filter web.config -Recurse -ErrorAction SilentlyContinue | Select-Object -First 200)) {
                        $t = Get-Content $wc.FullName -Raw -ErrorAction SilentlyContinue
                        if ($t -match '<authentication[^>]+mode\s*=\s*"Forms"' -or $t -match '<authorization>\s*<(deny|allow)') {
                            $forms += New-Object psobject -Property ([ordered]@{ Site = $s.name; File = $wc.FullName
                                FormsAuth = [bool]($t -match '<authentication[^>]+mode\s*=\s*"Forms"'); UrlAuthorization = [bool]($t -match '<authorization>') })
                        }
                    }
                }
            }
        } catch { }
    }
    $httpSys = @()
    try { $httpSys = @(netsh http show servicestate view=requestq 2>$null | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^https?://' } | Sort-Object -Unique) } catch { }
    New-Object psobject -Property ([ordered]@{
        Installed       = $installed
        Version         = $(if ($installed) { '{0}.{1}' -f $inet.MajorVersion, $inet.MinorVersion } else { '' })
        ServiceState    = $(if ($svc) { [string]$svc.Status } else { 'Not installed' })
        AspNet45        = $aspnet
        Sites           = $sites
        FormsOrUrlAuthz = $forms
        HttpSysUrls     = $httpSys
    })
}

function Get-InstalledKBs {
    # KB numbers from Get-HotFix plus the CBS package store (catches LCUs that Get-HotFix may miss).
    $kbs = @{}
    foreach ($h in @(Get-HotFix -ErrorAction SilentlyContinue)) { if ($h.HotFixID -match 'KB\d+') { $kbs[$matches[0].ToUpper()] = $true } }
    $pk = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages'
    if (Test-Path $pk) {
        foreach ($n in (Get-ChildItem $pk -ErrorAction SilentlyContinue | Select-Object -ExpandProperty PSChildName)) {
            if ($n -match '(?i)KB(\d{6,7})') { $state = (Get-ItemProperty "$pk\$n" -ErrorAction SilentlyContinue).CurrentState; if ($state -eq 112) { $kbs["KB$($matches[1])"] = $true } }
        }
    }
    $kbs
}

function Test-PendingReboot {
    # Servicing restarts only (CBS / Windows Update). PendingFileRenameOperations alone is common noise
    # (antivirus, installers) and is reported only with -IncludeFileRename.
    param([switch]$IncludeFileRename)
    $r = @()
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $r += 'CBS' }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $r += 'WindowsUpdate' }
    $pfr = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations
    if ($pfr -and $IncludeFileRename) { $r += 'PendingFileRename' }
    $r
}

function Get-OSKeyInfo($Config, [string]$Key) { $Config.operatingSystems | Where-Object { $_.key -eq $Key } | Select-Object -First 1 }

function Get-DotNetFixedVersion($Cve, [string]$Family, [string]$OsKey) {
    $fx = $Cve.fixedDotNet
    $specific = "$Family@$OsKey"
    if ($fx.PSObject.Properties[$specific]) { return [Version]$fx.$specific }
    if ($fx.PSObject.Properties[$Family])   { return [Version]$fx.$Family }
    return $null
}

function Select-ApplicablePackages {
    # Returns the packages for this machine, each with Action = Install / Skip and a Reason.
    # Rules: exact OS key match only; newest non-superseded OS cumulative only; one .NET package matching the installed .NET family.
    param($Config, $Manifest, $OS, $DotNet, $InstalledKBs)
    $out = @()
    if (-not $OS.ToolboxKey) { return $out }
    $mine = @($Config.packages | Where-Object { $_.os -contains $OS.ToolboxKey })
    $current = New-Object Version ('10.0.{0}.{1}' -f $OS.Build, $OS.UBR)
    foreach ($p in $mine) {
        $files = @($Manifest | Where-Object { $_.Id -eq $p.id })
        $action = 'Skip'; $reason = ''
        if ($OS.Architecture -ne 'x64') { $reason = "OS architecture is $($OS.Architecture); toolbox packages are x64" }
        elseif (-not $files) { $reason = 'Package files not on this media' }
        elseif ($p.type -eq 'DotNet-Combined') { $reason = 'Combined container: the per-version .NET package is used instead' }
        elseif ($p.type -eq 'OS-Cumulative') {
            if ($p.supersededBy -and ($mine | Where-Object { $_.kb -eq $p.supersededBy })) { $reason = "Superseded by $($p.supersededBy) (on this media)" }
            elseif ($InstalledKBs[$p.kb]) { $reason = 'Already installed' }
            elseif ($p.fixedBuild -and $current -ge [Version]$p.fixedBuild) { $reason = "OS already at $($OS.FullBuild) >= $($p.fixedBuild)" }
            else { $action = 'Install'; $reason = "OS build $($OS.FullBuild) -> $($p.fixedBuild)" }
        }
        elseif ($p.type -eq 'DotNet') {
            $want = $p.dotnet
            $matchFamily = ($want -eq $DotNet.V4Family) -or ($want -eq '3.5' -and $DotNet.Has35)
            if (-not $matchFamily) { $reason = ".NET $want package; installed .NET is $($DotNet.Summary)" }
            elseif ($InstalledKBs[$p.kb]) { $reason = 'Already installed' }
            else {
                $cve = $Config.cves | Where-Object { $_.kind -eq 'dotnet' } | Select-Object -First 1
                $fixed = Get-DotNetFixedVersion $cve $want $OS.ToolboxKey
                $have = if ($want -eq '3.5') { $DotNet.V35FileBuild } else { $DotNet.V4FileBuild }
                # 3.5 is serviced by the same package everywhere except Server 2016 (in the LCU) and Win11 26H1 (own package)
                $need35 = $false
                if ($want -ne '3.5' -and $DotNet.Has35 -and @('WS2016', 'W11-26H1') -notcontains $OS.ToolboxKey) {
                    $f35 = Get-DotNetFixedVersion $cve '3.5' $OS.ToolboxKey
                    if ($f35 -and (-not $DotNet.V35FileBuild -or $DotNet.V35FileBuild -lt $f35)) { $need35 = $true }
                }
                if ($fixed -and $have -and $have -ge $fixed -and -not $need35) { $reason = ".NET files already at $have >= $fixed" }
                elseif ($fixed -and $have -and $have -ge $fixed) { $action = 'Install'; $reason = ".NET $want already patched, but .NET 3.5 files $($DotNet.V35FileBuild) < $(Get-DotNetFixedVersion $cve '3.5' $OS.ToolboxKey)" }
                else { $action = 'Install'; $reason = ".NET $want files $have -> $fixed" }
            }
        }
        elseif ($p.type -eq 'SSU') {
            # decided below, once we know whether a cumulative update will be installed
            if ($InstalledKBs[$p.kb]) { $reason = 'Already installed' } else { $reason = 'PENDING-SSU' }
        }
        $out += New-Object psobject -Property ([ordered]@{ KB = $p.kb; Id = $p.id; Type = $p.type; Action = $action; Reason = $reason; Package = $p; Files = $files })
    }
    # Servicing stack update (Server 2016): only needed when a cumulative update is going to be installed
    $lcu = @($out | Where-Object { $_.Type -eq 'OS-Cumulative' -and $_.Action -eq 'Install' })
    foreach ($s in @($out | Where-Object { $_.Type -eq 'SSU' -and $_.Reason -eq 'PENDING-SSU' })) {
        if ($lcu) { $s.Action = 'Install'; $s.Reason = "Prerequisite for $($lcu[0].KB) (servicing stack); installed first" }
        else { $s.Reason = 'Not needed: no cumulative update to install' }
    }
    # Install order: servicing stack, then OS cumulative, then .NET
    $out | Sort-Object @{ Expression = { switch ($_.Type) { 'SSU' { 0 } 'OS-Cumulative' { 1 } default { 2 } } } }, KB
}
