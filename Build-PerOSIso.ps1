<#
.SYNOPSIS
  Builds one ISO per operating system from the verified staging folder made by Build-Toolbox.ps1.
  Each ISO holds the scripts, the documentation and ONLY that OS's Microsoft packages, with its own
  manifest / checksums / inventory, plus Scripts\media.json so the installer refuses to run on another OS.
  Run Build-Toolbox.ps1 first (it downloads and verifies the packages). Nothing is downloaded here.
.EXAMPLE
  .\Build-PerOSIso.ps1                       # all OS editions
  .\Build-PerOSIso.ps1 -Only Windows_Server_2019,Windows_Server_2022
#>
[CmdletBinding()]
param(
    [string]$PackagesFile = (Join-Path $PSScriptRoot 'packages.json'),
    [string]$OutputRoot   = (Join-Path $PSScriptRoot 'Output'),
    [string[]]$Only,                       # OS folder names, e.g. Windows_Server_2019
    [switch]$SkipMountTest
)
$ErrorActionPreference = 'Stop'
$cfg = Get-Content $PackagesFile -Raw | ConvertFrom-Json
$Stage = Join-Path $OutputRoot $cfg.toolbox
$Dest = Join-Path $OutputRoot 'Per_OS'
$Tmp = Join-Path $OutputRoot '_per_os_stage'
$Log = Join-Path $OutputRoot ("build-per-os-{0:yyyyMMdd-HHmmss}.log" -f (Get-Date))
function Say($m, $c = 'Gray') { $l = "[{0:HH:mm:ss}] {1}" -f (Get-Date), $m; Write-Host $l -ForegroundColor $c; Add-Content -Path $Log -Value $l }

$manifestFile = Join-Path $Stage 'Scripts\manifest.json'
if (-not (Test-Path $manifestFile)) { throw "No staging folder at $Stage. Run Build-Toolbox.ps1 first." }
$manifest = @((Get-Content $manifestFile -Raw | ConvertFrom-Json) | ForEach-Object { $_ })   # PS 5 returns a JSON array as one object
New-Item -ItemType Directory -Force -Path $Dest | Out-Null

# Staged files must still match the manifest (catches a staging folder changed after Build-Toolbox verified it)
Say "== Re-checking SHA-256 of the $($manifest.Count) staged packages" Cyan
foreach ($m in $manifest) {
    $f = Join-Path $Stage $m.File
    if (-not (Test-Path $f) -or (Get-FileHash $f -Algorithm SHA256).Hash -ne $m.SHA256) { throw "Staged file missing or changed: $($m.File). Rerun Build-Toolbox.ps1." }
}

if (-not ('IsoWriter' -as [type])) {
    Add-Type -TypeDefinition @'
using System; using System.IO; using System.Runtime.InteropServices; using System.Runtime.InteropServices.ComTypes;
public static class IsoWriter {
  public static void Write(object stream, string path, int blockSize, int totalBlocks) {
    IStream s = (IStream)stream; byte[] buf = new byte[blockSize * 512]; IntPtr pcb = Marshal.AllocHGlobal(8);
    try { using (FileStream fs = File.Create(path)) {
      long remaining = (long)totalBlocks * blockSize;
      while (remaining > 0) { int want = (int)Math.Min(buf.Length, remaining); s.Read(buf, want, pcb); int got = Marshal.ReadInt32(pcb); if (got <= 0) break; fs.Write(buf, 0, got); remaining -= got; } } }
    finally { Marshal.FreeHGlobal(pcb); } } }
'@
}

$labels = @{ 'Windows_Server_2012' = 'WINSEC_2026_WS2012'; 'Windows_Server_2012_R2' = 'WINSEC_2026_WS2012R2'; 'Windows_Server_2016' = 'WINSEC_2026_WS2016'
    'Windows_Server_2019' = 'WINSEC_2026_WS2019'; 'Windows_Server_2022' = 'WINSEC_2026_WS2022'; 'Windows_Server_2025' = 'WINSEC_2026_WS2025'
    'Windows_10' = 'WINSEC_2026_WIN10'; 'Windows_11' = 'WINSEC_2026_WIN11' }
$groups = $cfg.operatingSystems | Group-Object folder
if ($Only) { $groups = $groups | Where-Object { $Only -contains $_.Name } }
$summary = @()

foreach ($g in $groups) {
    $folder = $g.Name
    $keys = @($g.Group | ForEach-Object { $_.key })
    $names = @($g.Group | ForEach-Object { $_.name })
    $editionName = if ($folder -eq 'Windows_10') { 'Windows 10' } elseif ($folder -eq 'Windows_11') { 'Windows 11' } else { $names[0] }
    $label = $labels[$folder]; if (-not $label) { $label = ('WINSEC_2026_' + $folder) }; if ($label.Length -gt 32) { $label = $label.Substring(0, 32) }
    $isoName = "Windows_Offline_Security_Toolbox_2026_$folder.iso"
    $iso = Join-Path $Dest $isoName
    Say "== $editionName -> $isoName" Cyan

    # small per-OS part: README, START-HERE, Scripts, Documentation with filtered manifest/inventory/checksums
    $t = Join-Path $Tmp $folder
    if (Test-Path $t) { Remove-Item $t -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $t | Out-Null
    Copy-Item (Join-Path $Stage 'README.txt'), (Join-Path $Stage 'START-HERE.cmd') $t
    Copy-Item (Join-Path $Stage 'Scripts'), (Join-Path $Stage 'Documentation') $t -Recurse
    $mine = @($manifest | Where-Object { $_.File -like "$folder\*" })
    ConvertTo-Json -InputObject $mine -Depth 4 | Set-Content (Join-Path $t 'Scripts\manifest.json') -Encoding UTF8
    [pscustomobject]@{ name = $editionName; folder = $folder; osKeys = $keys; built = (Get-Date).ToString('s') } | ConvertTo-Json | Set-Content (Join-Path $t 'Scripts\media.json') -Encoding UTF8
    $inv = Join-Path $t 'Documentation\KB_Inventory.csv'
    if (Test-Path $inv) { $rows = @(Import-Csv $inv | Where-Object { $_.File -like "$folder\*" }); if ($rows) { $rows | Export-Csv $inv -NoTypeInformation -Encoding UTF8 } else { Set-Content $inv '"KB","Note"' -Encoding UTF8; Add-Content $inv '"NONE","No Microsoft package exists for this OS: mitigations only"' } }
    $map = Join-Path $t 'Documentation\CVE_Mapping.csv'
    if (Test-Path $map) { @(Import-Csv $map | Where-Object { $names -contains $_.OS }) | Export-Csv $map -NoTypeInformation -Encoding UTF8 }
    $sums = $mine | ForEach-Object { "{0} *{1}" -f $_.SHA256.ToLower(), ($_.File -replace '\\', '/') }
    Set-Content (Join-Path $t 'Documentation\Checksums_SHA256.txt') -Value (@("# SHA-256 of every Microsoft package on this media ($editionName edition). Generated {0:yyyy-MM-dd HH:mm}." -f (Get-Date)) + $sums) -Encoding ASCII

    $osDir = Join-Path $Stage $folder
    $need = (Get-ChildItem $osDir -Recurse -File | Measure-Object Length -Sum).Sum + 10MB
    $free = (Get-PSDrive ((Split-Path $iso -Qualifier).TrimEnd(':'))).Free
    if ($free -lt $need * 1.05 + 1GB) { throw ("Not enough space for {0}: need {1:N1} GB, free {2:N1} GB" -f $isoName, ($need / 1GB), ($free / 1GB)) }
    if (Test-Path $iso) { Remove-Item $iso -Force }

    $fsi = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
    $fsi.FileSystemsToCreate = 4; $fsi.UDFRevision = 0x102; $fsi.FreeMediaBlocks = 0; $fsi.VolumeName = $label
    $fsi.Root.AddTree($t, $false)        # README, START-HERE, Scripts, Documentation at the root
    $fsi.Root.AddTree($osDir, $true)     # \<OS folder> with its packages
    $img = $fsi.CreateResultImage()
    [IsoWriter]::Write($img.ImageStream, $iso, $img.BlockSize, $img.TotalBlocks)
    [void][Runtime.InteropServices.Marshal]::ReleaseComObject($fsi)
    $hash = (Get-FileHash $iso -Algorithm SHA256).Hash.ToLower()
    Set-Content "$iso.sha256" ("{0} *{1}" -f $hash, $isoName) -Encoding ASCII
    Say ("   written: {0:N2} GB, {1} package file(s), label {2}" -f ((Get-Item $iso).Length / 1GB), $mine.Count, $label) Green

    $mt = 'skipped'
    if (-not $SkipMountTest) {
        $di = Mount-DiskImage -ImagePath $iso -PassThru
        try {
            Start-Sleep 2
            $drv = ($di | Get-Volume).DriveLetter
            $bad = 0
            foreach ($m in $mine) { $f = "${drv}:\$($m.File)"; if (-not (Test-Path $f) -or (Get-FileHash $f -Algorithm SHA256).Hash -ne $m.SHA256) { $bad++; Say "   !! $($m.File) missing or hash differs" Red } }
            foreach ($s in 'README.txt', 'START-HERE.cmd', 'Scripts\Install-OfflineUpdates.ps1', 'Scripts\Verify-CVE-Remediation.ps1', 'Scripts\manifest.json', 'Scripts\media.json', "$folder") { if (-not (Test-Path "${drv}:\$s")) { $bad++; Say "   !! $s missing" Red } }
            $other = @(Get-ChildItem "${drv}:\" -Directory | Where-Object { $_.Name -like 'Windows_*' -and $_.Name -ne $folder })
            if ($other) { $bad++; Say "   !! other OS folders on this ISO: $($other.Name -join ', ')" Red }
            if ($bad) { throw "Mount test failed for ${isoName}: $bad problem(s)" }
            $mt = 'OK'
            Say "   mount test OK: only $folder, all $($mine.Count) package(s) re-hash correctly" Green
        } finally { Dismount-DiskImage -ImagePath $iso | Out-Null }
    }
    $summary += [pscustomobject]@{ Edition = $editionName; ISO = $isoName; GB = [math]::Round((Get-Item $iso).Length / 1GB, 2); Packages = $mine.Count; Label = $label; MountTest = $mt; SHA256 = $hash }
    Remove-Item $t -Recurse -Force
}
if (Test-Path $Tmp) { Remove-Item $Tmp -Recurse -Force -ErrorAction SilentlyContinue }
$summary | Export-Csv (Join-Path $Dest 'Per_OS_ISOs.csv') -NoTypeInformation -Encoding UTF8
$summary | Format-Table Edition, ISO, GB, Packages, MountTest -AutoSize | Out-String | ForEach-Object { Say $_ }
Say "DONE: $Dest" Green
