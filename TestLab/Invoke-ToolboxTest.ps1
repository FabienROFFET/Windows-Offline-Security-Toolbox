<#
.SYNOPSIS
  End-to-end test of the toolbox inside a Hyper-V test VM (created by New-ToolboxTestVM.ps1), from the
  toolbox ISO attached as a DVD drive. Every check is an explicit PASS/FAIL; results go to TestLab\Results.

  Phase A (from checkpoint 'clean-install'):
    A1 detection scripts run from the DVD           A2 dry run: expected plan, nothing changed
    A3 verification before install: NOT remediated A4 install as SYSTEM (wusa path, like an admin console)
    A5 restart -> automatic post-restart verification, then everything REMEDIATED
    A6 idempotency: second run installs nothing     A7 IIS never touched
  Phase B (back to 'clean-install'): negative / edge cases
    B1 tampered package -> refused (exit 6)         B2 restart already pending -> refused (exit 7)
    B3 IIS + Forms auth -> exposure HIGH reported   B4 install over PowerShell remoting -> DISM path works
  Phase R (only when asked): restart from INSIDE the remote session (the risky way) -> if Windows rolls the
    update back, the toolbox must say so (ROLLED BACK, NOT-REMEDIATED); a second install + clean restart must fix it
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Name,
    [Parameter(Mandatory)][string[]]$ExpectInstall,          # e.g. KB5143580,KB5137282
    [ValidateSet('A', 'B', 'AB', 'R')][string]$Phase = 'AB',
    [int]$InstallTimeoutMinutes = 120
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'LabCommon.ps1')
$cred = Get-LabCredential
$resDir = Join-Path $PSScriptRoot ("Results\{0}_{1:yyyyMMdd-HHmm}" -f $Name, (Get-Date)); New-Item -ItemType Directory -Force -Path $resDir | Out-Null
Get-VMDvdDrive -VMName $Name | Where-Object Path | ForEach-Object { Grant-VMFileAccess -VMName $Name -Path $_.Path }
$results = New-Object System.Collections.ArrayList
function Check([string]$Id, [string]$What, [bool]$Ok, [string]$Detail = '') {
    [void]$results.Add([pscustomobject]@{ Test = $Id; Check = $What; Result = $(if ($Ok) { 'PASS' } else { 'FAIL' }); Detail = $Detail })
    Lab ("{0,-4} {1}  {2}{3}" -f $Id, $(if ($Ok) { 'PASS' } else { 'FAIL' }), $What, $(if ($Detail) { "  [$Detail]" } else { '' })) $(if ($Ok) { 'PASS' } else { 'FAIL' })
}
function G([scriptblock]$Sb, [object[]]$ArgList = @()) { Invoke-Command -VMName $Name -Credential $cred -ScriptBlock $Sb -ArgumentList $ArgList }

# Runs a toolbox script inside the guest, from the DVD, as a local process (not through the remoting
# session) using a SYSTEM scheduled task: this is how wusa.exe behaves for an administrator at the console.
$runAsSystem = {
    param($ScriptName, $ScriptArgs, $Tag, $TimeoutMin, $Media)
    $dvd = (Get-CimInstance Win32_Volume | Where-Object { $_.DriveType -eq 5 -and $_.Label -eq 'WINSEC_TOOLBOX_2026' }).DriveLetter
    $root = if ($Media) { $Media } else { $dvd.TrimEnd(':') + ':' }
    New-Item -ItemType Directory -Force -Path C:\tblab | Out-Null
    $wrapper = "C:\tblab\$Tag.ps1"
    @"
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File '$root\Scripts\$ScriptName' $ScriptArgs *> 'C:\tblab\$Tag.out'
Set-Content -Path 'C:\tblab\$Tag.rc' -Value `$LASTEXITCODE
"@ | Set-Content $wrapper -Encoding ASCII
    Remove-Item "C:\tblab\$Tag.rc" -ErrorAction SilentlyContinue
    & schtasks.exe /Create /F /TN "tblab-$Tag" /SC ONCE /ST 23:59 /RU SYSTEM /RL HIGHEST /TR "powershell.exe -NoProfile -ExecutionPolicy Bypass -File $wrapper" | Out-Null
    & schtasks.exe /Run /TN "tblab-$Tag" | Out-Null
    $end = (Get-Date).AddMinutes($TimeoutMin)
    while (-not (Test-Path "C:\tblab\$Tag.rc") -and (Get-Date) -lt $end) { Start-Sleep 10 }
    & schtasks.exe /Delete /F /TN "tblab-$Tag" | Out-Null
    [pscustomobject]@{ Rc = $(if (Test-Path "C:\tblab\$Tag.rc") { [int](Get-Content "C:\tblab\$Tag.rc") } else { -999 }); Out = $(if (Test-Path "C:\tblab\$Tag.out") { Get-Content "C:\tblab\$Tag.out" -Raw } else { '' }) }
}
$state = {
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    [pscustomobject]@{ Build = "$($cv.CurrentBuildNumber).$($cv.UBR)"; HotFix = (@(Get-HotFix | ForEach-Object HotFixID | Sort-Object) -join ',')
        W3SVC = [string](Get-Service W3SVC -ErrorAction SilentlyContinue).Status; Features = (@(Get-WindowsFeature Web-* -ErrorAction SilentlyContinue | Where-Object Installed | ForEach-Object Name) -join ',') }
}
function Save([string]$File, [string]$Text) { Set-Content -Path (Join-Path $resDir $File) -Value $Text -Encoding UTF8 }
function Restart-Guest {
    # Restart like an admin console / the toolbox's -Restart: SYSTEM shutdown /r, with no PowerShell Direct
    # session open while Windows shuts down (an open remote session keeps the user hive loaded during shutdown).
    G { & schtasks.exe /Create /F /RU SYSTEM /SC ONCE /ST 23:59 /TN 'TB-LabRestart' /TR 'shutdown.exe /r /t 30 /d p:2:17' | Out-Null
        & schtasks.exe /Run /TN 'TB-LabRestart' | Out-Null }
    Start-Sleep -Seconds 150
}

function Wait-ToolboxDvd {
    # after a checkpoint restore the DVD volume can take a moment to appear in the guest
    for ($i = 0; $i -lt 24; $i++) {
        $l = G { (Get-CimInstance Win32_Volume | Where-Object { $_.DriveType -eq 5 -and $_.Label -eq 'WINSEC_TOOLBOX_2026' }).DriveLetter }
        if ($l) { Lab "Toolbox DVD visible in the guest as $l"; return $l }
        Start-Sleep 5
    }
    throw 'Toolbox DVD (WINSEC_TOOLBOX_2026) not visible in the guest after 2 minutes'
}

if ($Phase -match 'A') {
    Lab "=== Phase A on ${Name}: restore 'clean-install'" 'STEP'
    Restore-VMCheckpoint -VMName $Name -Name 'clean-install' -Confirm:$false
    Start-VM -VMName $Name -ErrorAction SilentlyContinue; Wait-VMPowerShellDirect -VMName $Name -Credential $cred -TimeoutMinutes 15; $null = Wait-ToolboxDvd
    $s0 = G $state

    # A1
    $r = G $runAsSystem @('Detect-OS.ps1', '', 'detect', 5); Save 'A1-detect.txt' $r.Out
    Check 'A1' 'Detect-OS.ps1 runs from the DVD and identifies the OS' ($r.Rc -eq 0 -and $r.Out -match 'Toolbox\s+: Windows Server') "rc=$($r.Rc)"
    $r = G $runAsSystem @('Check-InstalledUpdates.ps1', '', 'check', 5); Save 'A1-check.txt' $r.Out
    Check 'A1' 'Check-InstalledUpdates.ps1 runs' ($r.Rc -eq 0 -and $r.Out -match 'Plan') "rc=$($r.Rc)"

    # A2
    $r = G $runAsSystem @('Install-OfflineUpdates.ps1', '-DryRun', 'dryrun', 20); Save 'A2-dryrun.txt' $r.Out
    $planned = @([regex]::Matches($r.Out, '\[OK\]\s+Install\s+(KB\d+)') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
    Check 'A2' 'Dry run exit code 0' ($r.Rc -eq 0) "rc=$($r.Rc)"
    Check 'A2' 'Dry run plans exactly the expected KBs' ((($planned | Sort-Object) -join ',') -eq (($ExpectInstall | Sort-Object) -join ',')) "planned=$($planned -join ','); expected=$($ExpectInstall -join ',')"
    Check 'A2' 'Dry run verified SHA-256 + Microsoft signature of each planned file' (([regex]::Matches($r.Out, 'OK  sha256 \+ Microsoft signature')).Count -ge $ExpectInstall.Count)
    Check 'A2' 'Superseded 8 Dec LCU is skipped' ($r.Out -match 'Skip\s+KB\d+\s+OS-Cumulative\s+Superseded')
    $s1 = G $state
    Check 'A2' 'Dry run changed nothing (build, hotfixes)' ($s1.Build -eq $s0.Build -and $s1.HotFix -eq $s0.HotFix) "build $($s1.Build)"

    # A3
    $r = G $runAsSystem @('Verify-CVE-Remediation.ps1', '', 'verify0', 10); Save 'A3-verify-before.txt' $r.Out
    Check 'A3' 'Before install: verification reports NOT-REMEDIATED (exit 1)' ($r.Rc -eq 1 -and $r.Out -match 'NOT-REMEDIATED') "rc=$($r.Rc)"

    # A4
    Lab "A4: installing (this can take 20-60 min) ..." 'STEP'
    $t0 = Get-Date
    $r = G $runAsSystem @('Install-OfflineUpdates.ps1', '-Install -Force', 'install', $InstallTimeoutMinutes); Save 'A4-install.txt' $r.Out
    Lab ("A4 install took {0:N0} min" -f ((Get-Date) - $t0).TotalMinutes)
    Check 'A4' 'Install exit code 3010 (installed, restart required)' ($r.Rc -eq 3010) "rc=$($r.Rc)"
    foreach ($kb in $ExpectInstall) { Check 'A4' "$kb installed" ($r.Out -match "$kb`: Installed") }
    $task = G { & schtasks.exe /Query /TN 'OfflineSecurityToolbox-VerifyAfterReboot' 2>$null; $LASTEXITCODE }
    Check 'A4' 'Post-restart verification task scheduled' ($task[-1] -eq 0)
    $r = G $runAsSystem @('Verify-CVE-Remediation.ps1', '', 'verify1', 10); Save 'A4-verify-pending.txt' $r.Out
    Check 'A4' 'Before restart: not reported as remediated (PENDING-RESTART / NOT-REMEDIATED)' ($r.Rc -eq 1 -and $r.Out -match 'PENDING-RESTART|NOT-REMEDIATED') "rc=$($r.Rc)"

    # A5
    $before = (Get-Date)
    Restart-Guest
    Wait-VMRestart -VMName $Name -Credential $cred -After $before -TimeoutMinutes 60
    Lab 'A5: waiting up to 15 min for the post-restart verification task ...'
    $end = (Get-Date).AddMinutes(15); $ar = $null
    while ((Get-Date) -lt $end -and -not $ar) { Start-Sleep 30; $ar = G { Get-Content 'C:\ProgramData\OfflineSecurityToolbox\Logs\AfterReboot.log' -ErrorAction SilentlyContinue } }
    Save 'A5-afterreboot.log' ($ar -join "`r`n")
    Check 'A5' 'Post-restart verification ran by itself' ([bool]$ar) "$ar"
    Check 'A5' 'Post-restart verification found nothing remaining' ($ar -match 'remaining = None')
    $gone = G { & schtasks.exe /Query /TN 'OfflineSecurityToolbox-VerifyAfterReboot' 2>$null | Out-Null; $LASTEXITCODE }
    Check 'A5' 'Post-restart task removed itself' ($gone -ne 0)
    $r = G $runAsSystem @('Verify-CVE-Remediation.ps1', '', 'verify2', 10); Save 'A5-verify-after.txt' $r.Out
    Check 'A5' 'After restart: verification exit 0' ($r.Rc -eq 0) "rc=$($r.Rc)"
    foreach ($cve in 'CVE-2026-142748', 'CVE-2026-105519', 'CVE-2026-145705') {
        $ok = $r.Out -match "(?s)$cve.{0,80}?STATUS\s+:\s+(REMEDIATED|NOT-AFFECTED)"
        Check 'A5' "$cve REMEDIATED or NOT-AFFECTED" $ok
    }
    $s2 = G $state
    Lab "Build after: $($s2.Build)   hotfixes: $($s2.HotFix)"
    $rep = G { Get-ChildItem 'C:\ProgramData\OfflineSecurityToolbox\Reports' -Filter *CVE-Report* | Sort-Object LastWriteTime | Select-Object -Last 1 | ForEach-Object { Get-Content ($_.FullName -replace '\.\w+$', '.csv') -Raw } }
    Save 'A5-report.csv' $rep
    $csv = $rep | ConvertFrom-Csv
    $need = 'ComputerName', 'OS', 'OSBuild', 'DotNetVersions', 'IISStatus', 'KB', 'InstallResult', 'RestartRequired', 'RemediationStatus', 'RemainingVulnerabilities'
    Check 'A5' 'Report has every field required by the brief' (@($need | Where-Object { $csv[0].PSObject.Properties.Name -notcontains $_ }).Count -eq 0)

    # A6
    $r = G $runAsSystem @('Install-OfflineUpdates.ps1', '-Install -Force', 'install2', 30); Save 'A6-install-again.txt' $r.Out
    Check 'A6' 'Second install run: nothing to install, exit 0' ($r.Rc -eq 0 -and $r.Out -match 'Nothing to install') "rc=$($r.Rc)"
    # A7
    Check 'A7' 'IIS state/features unchanged by the toolbox' ($s2.W3SVC -eq $s0.W3SVC -and $s2.Features -eq $s0.Features) "W3SVC '$($s0.W3SVC)'->'$($s2.W3SVC)'"
}

if ($Phase -match 'B') {
    Lab "=== Phase B on ${Name}: restore 'clean-install'" 'STEP'
    Restore-VMCheckpoint -VMName $Name -Name 'clean-install' -Confirm:$false
    Start-VM -VMName $Name -ErrorAction SilentlyContinue; Wait-VMPowerShellDirect -VMName $Name -Credential $cred -TimeoutMinutes 15; $null = Wait-ToolboxDvd
    $s0 = G $state

    # B1 tampered copy of the media
    $first = $ExpectInstall[0]
    $t = G {
        param($kb)
        $dvd = (Get-CimInstance Win32_Volume | Where-Object { $_.DriveType -eq 5 -and $_.Label -eq 'WINSEC_TOOLBOX_2026' }).DriveLetter
        $m = Get-Content "$($dvd.TrimEnd(':')):\Scripts\manifest.json" -Raw | ConvertFrom-Json
        $e = $m | Where-Object { $_.KB -eq $kb } | Select-Object -Last 1
        New-Item -ItemType Directory -Force -Path C:\tbcopy | Out-Null
        Copy-Item "$($dvd.TrimEnd(':')):\Scripts", "$($dvd.TrimEnd(':')):\START-HERE.cmd" C:\tbcopy -Recurse -Force
        $dst = Join-Path C:\tbcopy $e.File; New-Item -ItemType Directory -Force -Path (Split-Path $dst) | Out-Null
        foreach ($x in $m | Where-Object { $_.Id -eq $e.Id }) { $d2 = Join-Path C:\tbcopy $x.File; New-Item -ItemType Directory -Force -Path (Split-Path $d2) | Out-Null; Copy-Item (Join-Path "$($dvd.TrimEnd(':')):\" $x.File) $d2 }
        Get-ChildItem C:\tbcopy -Recurse -File | ForEach-Object { $_.IsReadOnly = $false }   # files copied from a CD are read-only
        $fs = [IO.File]::Open($dst, 'Open', 'ReadWrite'); $fs.Position = [int64]($fs.Length / 2); $b = $fs.ReadByte(); $fs.Position -= 1; $fs.WriteByte(($b + 1) % 256); $fs.Close()
        $e.FileName
    } @($first)
    $r = G $runAsSystem @('Install-OfflineUpdates.ps1', "-Install -Force -OnlyKB $first", 'tamper', 20, 'C:\tbcopy'); Save 'B1-tampered.txt' $r.Out
    Check 'B1' "Tampered $t is refused before anything is installed (exit 6)" ($r.Rc -eq 6 -and $r.Out -match 'MISMATCH|SIGNATURE NOT VALID') "rc=$($r.Rc)"
    G { Remove-Item C:\tbcopy -Recurse -Force }

    # B2 restart already pending
    G { New-Item 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired' -Force | Out-Null }
    $r = G $runAsSystem @('Install-OfflineUpdates.ps1', '-Install -Force', 'pending', 20); Save 'B2-pending.txt' $r.Out
    Check 'B2' 'Install refused while a restart is pending (exit 7)' ($r.Rc -eq 7) "rc=$($r.Rc)"
    G { Remove-Item 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired' -Force -ErrorAction SilentlyContinue }
    $s1 = G $state
    Check 'B1/B2' 'Refused runs changed nothing' ($s1.Build -eq $s0.Build -and $s1.HotFix -eq $s0.HotFix)

    # B3 IIS + ASP.NET + Forms authentication (features come from the OS image; no network needed)
    $iisOk = G {
        $f = Install-WindowsFeature Web-Server, Web-Asp-Net45 -ErrorAction SilentlyContinue
        if ($f.Success) {
            Set-Content 'C:\inetpub\wwwroot\web.config' '<?xml version="1.0"?><configuration><system.web><authentication mode="Forms"><forms loginUrl="login.aspx"/></authentication><authorization><deny users="?"/></authorization></system.web></configuration>'
        }
        [bool]$f.Success
    }
    if ($iisOk) {
        $r = G $runAsSystem @('Verify-CVE-Remediation.ps1', '', 'iis', 10); Save 'B3-iis.txt' $r.Out
        Check 'B3' 'IIS with Forms auth detected, exposure HIGH' ($r.Out -match 'HIGH: IIS with Forms authentication')
        Check 'B3' 'ASP.NET on IIS detected for NemesIIS exposure' ($r.Out -match 'HIGH: ASP.NET 4.x on IIS present')
        $w0 = G { [string](Get-Service W3SVC).Status }
    } else { Check 'B3' 'IIS features installable from the image (offline)' $false 'Install-WindowsFeature failed: payload not in the image?' }

    # B4 install through PowerShell remoting (wusa does not work there; the installer must switch to DISM)
    Lab "B4: install over PowerShell Direct (remote session) ..." 'STEP'
    $r = G {
        $dvd = (Get-CimInstance Win32_Volume | Where-Object { $_.DriveType -eq 5 -and $_.Label -eq 'WINSEC_TOOLBOX_2026' }).DriveLetter
        $o = & "$($dvd.TrimEnd(':')):\Scripts\Install-OfflineUpdates.ps1" -Install -Force *>&1 | Out-String
        [pscustomobject]@{ Rc = $LASTEXITCODE; Out = $o }
    }
    Save 'B4-remote-install.txt' $r.Out
    Check 'B4' 'Remote-session install used DISM' ($r.Out -match 'with DISM')
    Check 'B4' 'Remote-session install succeeded (3010)' ($r.Rc -eq 3010) "rc=$($r.Rc)"
    if ($iisOk) { $w1 = G { [string](Get-Service W3SVC).Status }; Check 'B4' 'IIS still running after install (not stopped/disabled)' ($w1 -eq $w0) "$w0 -> $w1" }
    $before = Get-Date; Restart-Guest; Wait-VMRestart -VMName $Name -Credential $cred -After $before -TimeoutMinutes 60
    $r = G $runAsSystem @('Verify-CVE-Remediation.ps1', '', 'verifyB4', 10); Save 'B4-verify.txt' $r.Out
    Check 'B4' 'After DISM install + restart: everything remediated (exit 0)' ($r.Rc -eq 0) "rc=$($r.Rc)"
}

if ($Phase -eq 'R') {
    Lab "=== Phase R on ${Name}: restore 'clean-install'" 'STEP'
    Restore-VMCheckpoint -VMName $Name -Name 'clean-install' -Confirm:$false
    Start-VM -VMName $Name -ErrorAction SilentlyContinue; Wait-VMPowerShellDirect -VMName $Name -Credential $cred -TimeoutMinutes 15; $null = Wait-ToolboxDvd
    $r = G $runAsSystem @('Install-OfflineUpdates.ps1', '-Install -Force', 'install', $InstallTimeoutMinutes); Save 'R-install.txt' $r.Out
    Check 'R0' 'Install exit code 3010' ($r.Rc -eq 3010) "rc=$($r.Rc)"
    Lab 'R: restarting with Restart-Computer from INSIDE the remote session (the risky way) ...' 'STEP'
    $before = Get-Date; G { Restart-Computer -Force }; Wait-VMRestart -VMName $Name -Credential $cred -After $before -TimeoutMinutes 60
    $end = (Get-Date).AddMinutes(15); $ar = ''
    while ((Get-Date) -lt $end) { $ar = G { Get-Content C:\ProgramData\OfflineSecurityToolbox\Logs\AfterReboot.log -Raw -ErrorAction SilentlyContinue }; if ($ar) { break }; Start-Sleep 30 }
    $r = G $runAsSystem @('Verify-CVE-Remediation.ps1', '', 'verifyR', 10); Save 'R-verify-after-bad-restart.txt' $r.Out
    if ($r.Rc -eq 0) {
        Lab 'R: Windows did NOT roll back this time; rollback detection not exercised on this OS.' 'WARN'
    } else {
        Check 'R1' 'Rollback reported by the toolbox (ROLLED BACK + NOT-REMEDIATED, exit 1)' ($r.Rc -eq 1 -and $r.Out -match 'ROLLED BACK BY WINDOWS' -and $r.Out -match 'NOT-REMEDIATED') "rc=$($r.Rc)"
        Check 'R1' 'Post-restart log records the rollback' ($ar -match 'rolled back at restart') ($ar -split "`n" | Select-Object -Last 1)
        $r = G $runAsSystem @('Install-OfflineUpdates.ps1', '-Install -Force', 'install2', $InstallTimeoutMinutes); Save 'R-install-again.txt' $r.Out
        Check 'R2' 'Second install exit code 3010' ($r.Rc -eq 3010) "rc=$($r.Rc)"
        $before = Get-Date; Restart-Guest; Wait-VMRestart -VMName $Name -Credential $cred -After $before -TimeoutMinutes 60
        $r = G $runAsSystem @('Verify-CVE-Remediation.ps1', '', 'verifyR2', 10); Save 'R-verify-final.txt' $r.Out
        Check 'R2' 'After second install + clean restart: everything remediated (exit 0)' ($r.Rc -eq 0) "rc=$($r.Rc)"
    }
}
$results | Export-Csv (Join-Path $resDir 'results.csv') -NoTypeInformation -Encoding UTF8
$fail = @($results | Where-Object Result -eq 'FAIL')
Lab ("=== {0}: {1} checks, {2} PASS, {3} FAIL. Results: {4}" -f $Name, $results.Count, ($results.Count - $fail.Count), $fail.Count, $resDir) $(if ($fail) { 'FAIL' } else { 'PASS' })
$results
