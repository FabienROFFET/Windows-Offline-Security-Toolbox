<#
.SYNOPSIS
  Installs, from this media, only the Microsoft updates that match THIS machine (OS, build, architecture, .NET version).

.DESCRIPTION
  Without -Install this script is a DRY RUN: it shows what would be installed and why, and changes nothing.

  Selection rules:
    - Package OS must match this OS exactly (by build number and server/client); never another OS.
    - x64 only. Server 2012 / 2012 R2: nothing is installed (no Microsoft fix exists; see IIS_Mitigations).
    - OS cumulative updates: only the newest one on the media (the 10 Dec 2026 out-of-band LCU, which already
      contains the 8 Dec fixes). The superseded 8 Dec LCU is used only with -UseSupersededLCU.
    - Skipped when the KB is already installed or the OS build is already at/after the fixed build.
    - .NET: only the package for the installed .NET Framework 4.x family (4.7.2 / 4.8 / 4.8.1), skipped if already patched.
      "Combined" .NET catalog containers are never installed (they would duplicate the per-version package).
    - Every file is checked before use: SHA-256 against the manifest, and a valid Microsoft Authenticode signature.
  Nothing here disables, stops or reconfigures IIS or ASP.NET.

.PARAMETER Install       Actually install. Without it: dry run.
.PARAMETER DryRun        Explicit dry run (the default anyway).
.PARAMETER Restart       Restart automatically at the end if an update needs it (asks first unless -Force).
.PARAMETER Force         No confirmation prompts.
.PARAMETER Method        Auto (default) | Wusa | Dism. Auto uses DISM for multi-file (checkpoint) packages and in remote sessions.
.PARAMETER OnlyKB        Restrict to these KBs (still subject to all compatibility checks).
.PARAMETER ExcludeKB     Never install these KBs.
.PARAMETER UseSupersededLCU   Install the 8 Dec LCU instead of the out-of-band one (fallback only).
.PARAMETER IgnorePendingReboot  Install even if a restart is already pending (not recommended).
.PARAMETER NoVerifyAfterReboot  Do not schedule the automatic post-restart verification.

.EXAMPLE
  .\Install-OfflineUpdates.ps1                 # dry run
  .\Install-OfflineUpdates.ps1 -Install        # install, ask before restart
  .\Install-OfflineUpdates.ps1 -Install -Restart -Force
#>
[CmdletBinding()]
param(
    [switch]$Install,
    [switch]$DryRun,
    [switch]$Restart,
    [switch]$Force,
    [ValidateSet('Auto', 'Wusa', 'Dism')][string]$Method = 'Auto',
    [string[]]$OnlyKB,
    [string[]]$ExcludeKB,
    [switch]$UseSupersededLCU,
    [switch]$IgnorePendingReboot,
    [switch]$NoVerifyAfterReboot
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'ToolboxCommon.ps1')
if ($DryRun) { $Install = $false }
$mode = if ($Install) { 'INSTALL' } else { 'DRY-RUN' }

$logDir = Join-Path $script:DataRoot 'Logs'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$stamp = '{0:yyyyMMdd-HHmmss}' -f (Get-Date)
$log = Join-Path $logDir "Install_${stamp}_$mode.log"
function L([string]$m, [string]$lvl = 'INFO') { Write-ToolboxLog -Message $m -Level $lvl -LogFile $log }

L "Offline Security Toolbox - Install-OfflineUpdates ($mode)" 'STEP'
L "Media: $script:ToolboxRoot   Log: $log"
if (-not (Test-IsAdmin)) {
    if ($Install) { L 'Run this from an elevated PowerShell (Run as administrator).' 'ERROR'; exit 5 }
    L 'Not elevated: dry run continues, but installed-update detection may be incomplete.' 'WARN'
}

$cfg = Get-ToolboxConfig
$manifest = Get-ToolboxManifest
$os = Get-ToolboxOS
$net = Get-DotNetInfo
$iis = Get-IISInfo
$kbs = Get-InstalledKBs
$pending = @(Test-PendingReboot)

L ("Computer : {0}" -f $os.ComputerName)
L ("OS       : {0}  build {1}  {2}  toolbox key: {3}" -f $os.Caption, $os.FullBuild, $os.Architecture, $(if ($os.ToolboxKey) { $os.ToolboxKey } else { 'UNSUPPORTED' }))
L (".NET     : {0}  (release {1}, 4.x files {2}, 3.5 files {3})" -f $net.Summary, $net.Release, $net.V4FileBuild, $net.V35FileBuild)
L ("IIS      : {0}" -f $(if ($iis.Installed) { "IIS $($iis.Version), W3SVC $($iis.ServiceState), ASP.NET 4.x: $($iis.AspNet45)" } else { 'not installed' }))
if ($pending) { L ("Restart already pending: {0}" -f ($pending -join ', ')) 'WARN' }

if (-not $os.ToolboxKey) { L "This OS ($($os.Caption), build $($os.Build)) is not covered by this toolbox. Nothing will be installed." 'ERROR'; exit 2 }
$osInfo = Get-OSKeyInfo $cfg $os.ToolboxKey
$scope = Get-MediaScope
if ($scope -and @($scope.osKeys) -notcontains $os.ToolboxKey) {
    L ("WRONG ISO: this media is the '{0}' edition, but this machine is {1}. Nothing will be installed." -f $scope.name, $osInfo.name) 'ERROR'
    L ("Use the ISO for {0} (or the full multi-OS ISO)." -f $osInfo.name) 'ERROR'
    exit 2
}
if ($scope) { L ("Media    : single-OS edition '{0}'" -f $scope.name) }
if (-not $osInfo.supported) {
    L "$($osInfo.name) is out of support: Microsoft published NO fix for these CVEs on it. Nothing will be installed." 'WARN'
    L "Read $($script:ToolboxRoot)\$($osInfo.folder)\IIS_Mitigations\READ_ME_FIRST.txt and run Assess-IISExposure.ps1." 'WARN'
    exit 3
}
if ($os.Architecture -ne 'x64') { L "Architecture $($os.Architecture): this toolbox only carries x64 packages." 'ERROR'; exit 2 }
if (-not $manifest) { L 'manifest.json missing: media incomplete.' 'ERROR'; exit 4 }

# ---------------------------------------------------------------- selection
$plan = @(Select-ApplicablePackages -Config $cfg -Manifest $manifest -OS $os -DotNet $net -InstalledKBs $kbs)
if ($UseSupersededLCU) {
    foreach ($p in $plan) {
        if ($p.Type -ne 'OS-Cumulative') { continue }
        if ($p.Package.supersededBy -and $p.Reason -like 'Superseded*') { $p.Action = 'Install'; $p.Reason = 'Fallback requested (-UseSupersededLCU)' }
        elseif (-not $p.Package.supersededBy -and $p.Action -eq 'Install') { $p.Action = 'Skip'; $p.Reason = 'Skipped: -UseSupersededLCU' }
    }
}
foreach ($p in $plan) {
    if ($OnlyKB -and $OnlyKB -notcontains $p.KB -and $p.Action -eq 'Install') { $p.Action = 'Skip'; $p.Reason = 'Not in -OnlyKB' }
    if ($ExcludeKB -and $ExcludeKB -contains $p.KB -and $p.Action -eq 'Install') { $p.Action = 'Skip'; $p.Reason = 'Excluded (-ExcludeKB)' }
}
L 'Plan:' 'STEP'
foreach ($p in $plan) { L ("  {0,-8} {1,-10} {2,-16} {3}" -f $p.Action, $p.KB, $p.Type, $p.Reason) $(if ($p.Action -eq 'Install') { 'OK' } else { 'INFO' }) }
$todo = @($plan | Where-Object { $_.Action -eq 'Install' })
if (-not $todo) { L 'Nothing to install on this machine. Run Verify-CVE-Remediation.ps1 for the CVE status.' 'OK' }

# ---------------------------------------------------------------- integrity check of the media files (also in dry run)
$bad = 0
foreach ($p in $todo) {
    foreach ($f in $p.Files) {
        $path = Join-Path $script:ToolboxRoot $f.File
        if (-not (Test-Path $path)) { L "  MISSING on media: $($f.File)" 'ERROR'; $bad++; continue }
        L "  Checking $($f.FileName) ..."
        $sha = (Get-FileHash -Path $path -Algorithm SHA256).Hash
        $sig = Get-AuthenticodeSignature -FilePath $path
        $sigOk = ($sig.Status -eq 'Valid' -and $sig.SignerCertificate.Subject -match 'O=Microsoft Corporation')
        if ($sha -ne $f.SHA256) { L "  SHA-256 MISMATCH: $($f.FileName)  expected $($f.SHA256)  got $sha" 'ERROR'; $bad++ }
        elseif (-not $sigOk) { L "  SIGNATURE NOT VALID ($($sig.Status)): $($f.FileName)" 'ERROR'; $bad++ }
        else { L "  OK  sha256 + Microsoft signature: $($f.FileName)" 'OK' }
    }
}
if ($bad) { L "$bad file(s) failed verification: nothing will be installed." 'ERROR'; exit 6 }

$free = (Get-WmiObject Win32_LogicalDisk -Filter "DeviceID='$($env:SystemDrive)'").FreeSpace
if ($todo | Where-Object { $_.Type -eq 'OS-Cumulative' }) {
    if ($free -lt 10GB) { L ("Only {0:N1} GB free on {1}: cumulative updates need about 10 GB." -f ($free / 1GB), $env:SystemDrive) 'WARN' }
}
if ($pending -and $todo -and -not $IgnorePendingReboot) {
    L 'A restart is already pending. Restart first, then run this again (or use -IgnorePendingReboot).' 'ERROR'
    if ($Install) { exit 7 }
}

if (-not $Install) {
    L "DRY RUN finished: $($todo.Count) package(s) would be installed. Nothing was changed." 'STEP'
    L "To install:  .\Install-OfflineUpdates.ps1 -Install"
    exit 0
}
if ($todo -and -not $Force) {
    $a = Read-Host ("Install {0} package(s) on {1}? [y/N]" -f $todo.Count, $os.ComputerName)
    if ($a -notmatch '^(y|yes|o|oui)$') { L 'Cancelled by administrator.' 'WARN'; exit 1 }
}

# ---------------------------------------------------------------- install
$results = @()
$needRestart = $false
$remote = [bool]$PSSenderInfo
foreach ($p in $todo) {
    $files = @($p.Files)
    $target = $files | Where-Object { $_.FileName -match [regex]::Escape($p.KB.ToLower()) } | Select-Object -First 1
    if (-not $target) { $target = $files[-1] }
    $path = Join-Path $script:ToolboxRoot $target.File
    $useDism = ($Method -eq 'Dism') -or ($Method -eq 'Auto' -and ($files.Count -gt 1 -or $remote))
    $t0 = Get-Date
    $b = [int]$os.Build; $ssuDone = $false
    if ($p.Type -eq 'OS-Cumulative' -and $b -ge 17763 -and $b -lt 26100) {
        # Combined SSU+LCU package. Installed in one transaction on an old servicing stack, Windows rolls the whole thing
        # back at restart (0x800f0922, seen on Server 2019 17763.3650). Microsoft's documented order: servicing stack first.
        $sdir = Join-Path $script:DataRoot "Extract\$($p.KB)-SSU"
        if (Test-Path $sdir) { Remove-Item $sdir -Recurse -Force }
        New-Item -ItemType Directory -Path $sdir -Force | Out-Null
        L "Extracting the servicing stack from $($target.FileName) to install it first" 'STEP'
        & "$env:windir\System32\expand.exe" "-F:SSU-*.cab" "$path" "$sdir" | Out-Null
        $ssu = Get-ChildItem $sdir -Filter 'SSU-*.cab' -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($ssu) {
            $slog = Join-Path $logDir "DISM_$($p.KB)_SSU_$stamp.log"
            $sp = Start-Process -FilePath "$env:windir\System32\dism.exe" -ArgumentList @('/Online', '/Add-Package', "/PackagePath:`"$($ssu.FullName)`"", '/Quiet', '/NoRestart', "/LogPath:`"$slog`"") -Wait -PassThru -WindowStyle Hidden
            $sc = $sp.ExitCode
            if ($sc -eq 0 -or $sc -eq 3010 -or $sc -eq -2146498530) { $ssuDone = $true; L ("  Servicing stack {0}: OK (exit code {1})" -f $ssu.Name, $sc) 'OK' }
            else { L ("  Servicing stack {0}: exit code {1} / 0x{1:X8}; continuing with the full package (see {2})" -f $ssu.Name, $sc, $slog) 'WARN' }
        } else { L "  No separate servicing stack inside this package" 'INFO' }
        Remove-Item $sdir -Recurse -Force -ErrorAction SilentlyContinue
    }
    if ($useDism) {
        # DISM finds the checkpoint/prerequisite .msu files that sit in the same folder (Windows 11 24H2 / Server 2025 model).
        $dlog = Join-Path $logDir "DISM_$($p.KB)_$stamp.log"
        if ([int]$os.Build -lt 26100) {
            # Before Windows 11 24H2 / Server 2025, DISM cannot add an .msu to the running OS (0x80070032, seen on 14393 and 17763): unpack it and add its .cab files.
            $xdir = Join-Path $script:DataRoot "Extract\$($p.KB)"
            if (Test-Path $xdir) { Remove-Item $xdir -Recurse -Force }
            New-Item -ItemType Directory -Path $xdir -Force | Out-Null
            L "Installing $($p.KB) with DISM (unpacking the .msu first, required on this Windows version): $path" 'STEP'
            & "$env:windir\System32\expand.exe" -F:* "$path" "$xdir" | Out-Null
            $cabs = @(Get-ChildItem $xdir -Filter '*.cab' | Where-Object { $_.Name -notmatch '^WSUSSCAN' -and -not ($ssuDone -and $_.Name -match '^SSU-') } |
                Sort-Object @{ Expression = { if ($_.Name -match '^SSU-') { 0 } else { 1 } } }, Name)
            if (-not $cabs) { L "  No package .cab found inside $($target.FileName)" 'ERROR'; $code = 1 }
            else {
                $code = 0
                foreach ($c in $cabs) {
                    L "  DISM /Add-Package $($c.Name)" 'INFO'
                    $pr = Start-Process -FilePath "$env:windir\System32\dism.exe" -ArgumentList @('/Online', '/Add-Package', "/PackagePath:`"$($c.FullName)`"", '/Quiet', '/NoRestart', "/LogPath:`"$dlog`"") -Wait -PassThru -WindowStyle Hidden
                    $cc = $pr.ExitCode
                    if ($cc -eq 3010 -or $cc -eq 1641) { if ($code -eq 0) { $code = 3010 } }
                    elseif ($cc -ne 0) { $code = $cc; break }
                }
            }
            Remove-Item $xdir -Recurse -Force -ErrorAction SilentlyContinue
            $proc = New-Object psobject -Property @{ ExitCode = $code }
        } else {
            L "Installing $($p.KB) with DISM: $path" 'STEP'
            $proc = Start-Process -FilePath "$env:windir\System32\dism.exe" -ArgumentList @('/Online', '/Add-Package', "/PackagePath:`"$path`"", '/Quiet', '/NoRestart', "/LogPath:`"$dlog`"") -Wait -PassThru -WindowStyle Hidden
        }
    } else {
        $wlog = Join-Path $logDir "WUSA_$($p.KB)_$stamp.evtx"
        L "Installing $($p.KB) with wusa.exe: $path" 'STEP'
        $proc = Start-Process -FilePath "$env:windir\System32\wusa.exe" -ArgumentList @("`"$path`"", '/quiet', '/norestart', "/log:`"$wlog`"") -Wait -PassThru
    }
    $code = $proc.ExitCode
    $mins = [math]::Round(((Get-Date) - $t0).TotalMinutes, 1)
    switch ($code) {
        0           { $res = 'Installed'; $rr = $false }
        3010        { $res = 'Installed'; $rr = $true }
        1641        { $res = 'Installed'; $rr = $true }
        2359302     { $res = 'AlreadyInstalled'; $rr = $false }      # 0x00240006
        -2145124329 { $res = 'NotApplicable'; $rr = $false }         # 0x80240017
        -2146498530 { $res = 'NotApplicable'; $rr = $false }         # 0x800F081E
        default     { $res = 'Failed'; $rr = $false }
    }
    if ($rr) { $needRestart = $true }
    $lvl = if ($res -eq 'Failed') { 'ERROR' } elseif ($res -eq 'NotApplicable') { 'WARN' } else { 'OK' }
    L ("  {0}: {1} (exit code {2} / 0x{3:X8}) in {4} min{5}" -f $p.KB, $res, $code, $code, $mins, $(if ($rr) { ', restart required' } else { '' })) $lvl
    if ($res -eq 'NotApplicable') { L "  Windows reports the package is not applicable: a prerequisite may be missing or a newer update is already installed." 'WARN' }
    if ($res -eq 'Failed') { L "  See $(if ($useDism) { $dlog } else { 'the WUSA log' }) and %windir%\Logs\CBS\CBS.log" 'ERROR' }
    $results += New-Object psobject -Property ([ordered]@{ Time = (Get-Date).ToString('s'); KB = $p.KB; Type = $p.Type; File = $target.FileName
        Method = $(if ($useDism) { 'DISM' } else { 'WUSA' }); ExitCode = $code; Result = $res; RestartRequired = $rr; Minutes = $mins })
}
if (-not $needRestart -and (Test-PendingReboot)) { $needRestart = $true }

# results file, read by Verify-CVE-Remediation.ps1
$stateFile = Join-Path $script:DataRoot 'last_install.json'
New-Object psobject -Property ([ordered]@{ Computer = $os.ComputerName; Started = $stamp; Results = $results; RestartRequired = $needRestart; Log = $log }) |
    ConvertTo-Json -Depth 4 | Set-Content -Path $stateFile -Encoding UTF8
L "Results saved: $stateFile"

# ---------------------------------------------------------------- post-restart verification
if ($needRestart -and -not $NoVerifyAfterReboot) {
    $local = Join-Path $script:DataRoot 'Scripts'
    New-Item -ItemType Directory -Force -Path $local | Out-Null
    Copy-Item (Join-Path $PSScriptRoot '*') $local -Force
    $cmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$local\Verify-CVE-Remediation.ps1`" -AfterReboot"
    & schtasks.exe /Create /F /TN 'OfflineSecurityToolbox-VerifyAfterReboot' /SC ONSTART /DELAY 0003:00 /RU SYSTEM /RL HIGHEST /TR $cmd | Out-Null
    if ($LASTEXITCODE -eq 0) { L 'Scheduled: CVE verification will run automatically 3 minutes after the restart (task removes itself).' 'OK' }
    else { L 'Could not schedule post-restart verification; run Verify-CVE-Remediation.ps1 manually after the restart.' 'WARN' }
}

$failed = @($results | Where-Object { $_.Result -eq 'Failed' })
L ("Summary: {0} installed, {1} failed, restart required: {2}" -f @($results | Where-Object { $_.Result -eq 'Installed' }).Count, $failed.Count, $needRestart) 'STEP'
if ($needRestart) {
    L 'IMPORTANT: the CVEs are NOT remediated until the machine restarts.' 'WARN'
    if ($Restart) {
        $go = $Force
        if (-not $go) { $go = ((Read-Host 'Restart now? [y/N]') -match '^(y|yes|o|oui)$') }
        if ($go) { L 'Restarting in 60 seconds.' 'WARN'; & shutdown.exe /r /t 60 /c 'Offline Security Toolbox: restart to complete security updates' /d p:2:17; exit 3010 }
    }
    if ($remote) {
        L 'Remote session: do NOT restart with Restart-Computer inside this session. Windows can roll the update back at boot' 'WARN'
        L '(seen on Server 2019: 0x800f0922). Use -Restart (schedules the restart and lets this session close), or restart from' 'WARN'
        L 'the console / Restart-Computer -ComputerName from another machine after closing this session.' 'WARN'
    }
    L 'Restart the server when convenient, then check: Verify-CVE-Remediation.ps1 (runs automatically if scheduled).'
    exit 3010
}
L 'No restart needed. Running verification now.'
& (Join-Path $PSScriptRoot 'Verify-CVE-Remediation.ps1')
if ($failed) { exit 1 } else { exit 0 }
