<#
.SYNOPSIS
  Builds Windows_Offline_Security_Toolbox_2026.iso: downloads the Microsoft packages listed in packages.json
  from the Microsoft Update Catalog, verifies them, lays out the toolbox, writes documentation and makes the ISO.

.DESCRIPTION
  Run on an internet-connected Windows 10/11 or Server 2016+ machine (PowerShell 5.1, admin not required).
  Every step is re-runnable: files already downloaded and verified are not downloaded again.

  Steps:  1. Catalog lookup (by KB, filtered by exact title)    2. Download (BITS, fallback HTTP)
          3. Verify: catalog SHA-1/SHA-256 digest, Authenticode signature (Microsoft), SHA-256
          4. Stage ISO layout + Scripts + Documentation + manifest.json
          5. Build UDF ISO (oscdimg if the ADK is installed, else built-in IMAPI2)   6. Mount + re-hash test

.EXAMPLE
  .\Build-Toolbox.ps1                     # everything
  .\Build-Toolbox.ps1 -SkipIso            # download + stage only
  .\Build-Toolbox.ps1 -OnlyKB KB5137295   # quick test with one package
#>
[CmdletBinding()]
param(
  [string]$PackagesFile = (Join-Path $PSScriptRoot 'packages.json'),
  [string]$OutputRoot   = (Join-Path $PSScriptRoot 'Output'),
  [string]$IsoName      = 'Windows_Offline_Security_Toolbox_2026.iso',
  [string]$VolumeLabel  = 'WINSEC_TOOLBOX_2026',
  [string[]]$OnlyKB,
  [switch]$SkipDownload,
  [switch]$SkipIso,
  [switch]$SkipMountTest
)
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$cfg     = Get-Content $PackagesFile -Raw | ConvertFrom-Json
$Stage   = Join-Path $OutputRoot $cfg.toolbox
$Static  = Join-Path $PSScriptRoot 'Toolbox'
$Log     = Join-Path $OutputRoot ("build-{0:yyyyMMdd-HHmmss}.log" -f (Get-Date))
New-Item -ItemType Directory -Force -Path $Stage | Out-Null
function Say($m, $c = 'Gray') { $l = "[{0:HH:mm:ss}] {1}" -f (Get-Date), $m; Write-Host $l -ForegroundColor $c; Add-Content -Path $Log -Value $l }

# ---------------------------------------------------------------- Microsoft Update Catalog
$Catalog = 'https://www.catalog.update.microsoft.com'
function Search-Catalog([string]$Kb) {
  for ($try = 1; $try -le 3; $try++) {
    try { $html = (Invoke-WebRequest ("$Catalog/Search.aspx?q=$Kb&nocache={0}" -f [DateTime]::UtcNow.Ticks) -UseBasicParsing -TimeoutSec 90 -Headers @{ 'Accept-Language' = 'en-US,en;q=0.9' }).Content; break }
    catch { if ($try -eq 3) { throw }; Start-Sleep 5 }
  }
  foreach ($m in [regex]::Matches($html, '<tr id="([0-9a-f\-]{36})_R\d+".*?</tr>', 'Singleline')) {
    $c = [regex]::Matches($m.Value, '<td[^>]*>(.*?)</td>', 'Singleline') | ForEach-Object { [Net.WebUtility]::HtmlDecode(($_.Groups[1].Value -replace '<[^>]+>', '' -replace '\s+', ' ').Trim()) }
    [pscustomobject]@{ Guid = $m.Groups[1].Value; Title = $c[1]; Products = $c[2]; Classification = $c[3]; Date = $c[4]; Size = ($c[6] -replace ' \d+$', '') }
  }
}
function Get-CatalogFiles([string]$Guid) {
  $ids  = '[{"size":0,"languages":"","uidInfo":"' + $Guid + '","updateID":"' + $Guid + '"}]'
  $body = 'updateIDs=' + [uri]::EscapeDataString($ids) + '&updateIDsBlockedForImport=&wsusApiPresent=&contentImport=&sku=&serverName=&ssl=&portNumber=&version='
  $js   = (Invoke-WebRequest "$Catalog/DownloadDialog.aspx" -Method Post -Body $body -ContentType 'application/x-www-form-urlencoded' -UseBasicParsing -TimeoutSec 90).Content
  $files = @{}
  foreach ($m in [regex]::Matches($js, "downloadInformation\[\d+\]\.files\[(\d+)\]\.(url|digest|fileName|sha256)\s*=\s*'([^']*)'")) {
    $i = $m.Groups[1].Value; if (-not $files[$i]) { $files[$i] = @{} }; $files[$i][$m.Groups[2].Value] = $m.Groups[3].Value
  }
  foreach ($k in ($files.Keys | Sort-Object)) {
    $f = $files[$k]; if (-not $f.url) { continue }
    $name = if ($f.fileName) { $f.fileName } else { [IO.Path]::GetFileName(([uri]$f.url).AbsolutePath) }
    [pscustomobject]@{ Url = ($f.url -replace '^http:', 'https:'); FileName = $name; Digest = $f.digest; Sha256B64 = $f.sha256 }
  }
}

# ---------------------------------------------------------------- download + verification
function Get-Hash([string]$Path, [string]$Algo) { (Get-FileHash -Path $Path -Algorithm $Algo).Hash }
function Test-CatalogDigest($File, $Info) {
  # The catalog publishes a base64 SHA-1 (older) and/or SHA-256 digest. Return $true/$false, or $null if none published.
  $hex = { param($b64) ([BitConverter]::ToString([Convert]::FromBase64String($b64)) -replace '-', '') }
  if ($Info.Sha256B64) { return ((Get-Hash $File SHA256) -eq (& $hex $Info.Sha256B64)) }
  if ($Info.Digest)    { $h = & $hex $Info.Digest; $algo = if ($h.Length -eq 64) { 'SHA256' } else { 'SHA1' }; return ((Get-Hash $File $algo) -eq $h) }
  return $null
}
function Save-File($Url, $Dest) {
  $tmp = "$Dest.part"; if (Test-Path $tmp) { Remove-Item $tmp -Force }
  $ok = $false
  if (Get-Command Start-BitsTransfer -ErrorAction SilentlyContinue) {
    try { Start-BitsTransfer -Source $Url -Destination $tmp -Priority Foreground -ErrorAction Stop; $ok = $true } catch { Say "    BITS failed ($($_.Exception.Message)); falling back to HTTP" Yellow }
  }
  if (-not $ok) { (New-Object Net.WebClient).DownloadFile($Url, $tmp) }
  Move-Item $tmp $Dest -Force
}

$osByKey = @{}; foreach ($o in $cfg.operatingSystems) { $osByKey[$o.key] = $o }
$manifest = New-Object System.Collections.ArrayList
$problems = New-Object System.Collections.ArrayList
$packages = $cfg.packages | Where-Object { -not $OnlyKB -or $OnlyKB -contains $_.kb }

foreach ($p in $packages) {
  $o = $osByKey[$p.os[0]]
  $rel = if ($p.sub) { Join-Path $o.folder (Join-Path $p.sub $p.kb) } else { Join-Path $o.folder $p.kb }
  $dir = Join-Path $Stage $rel
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
  Say "== $($p.kb)  [$($p.id)]  -> $rel" Cyan
  $infoFile = Join-Path $dir 'catalog.json'
  $cached = $null
  if (Test-Path $infoFile) {
    # reuse the catalog entry resolved earlier if every file is still on disk (verified again below)
    $cached = Get-Content $infoFile -Raw | ConvertFrom-Json
    if (@($cached.Files | Where-Object { -not (Test-Path (Join-Path $dir $_.FileName)) }).Count) { $cached = $null }
  }
  if ($cached -or ($SkipDownload -and (Test-Path $infoFile))) {
    $hit = if ($cached) { $cached } else { Get-Content $infoFile -Raw | ConvertFrom-Json }; $files = @($hit.Files)
  } else {
    $rows = @()
    for ($try = 1; $try -le 4 -and $rows.Count -eq 0; $try++) {
      if ($try -gt 1) { Say "   catalog returned no matching row, retry $try/4 ..." Yellow; Start-Sleep 10 }
      $all = @(Search-Catalog $p.kb)
      $rows = @($all | Where-Object { $_.Title -match $p.titleMatch })
      if (-not $rows) { foreach ($a in $all) { Say "     catalog row: $($a.Title)" DarkGray } }
    }
    if ($rows.Count -lt 1) { Say "   !! no catalog entry matches '$($p.titleMatch)'" Red; [void]$problems.Add("$($p.kb): not found in catalog"); continue }
    if ($p.kb -eq 'KB5138063') { $rows = @($rows) }   # two architecture rows with identical titles: resolved below by file name
    $files = @(); foreach ($r in $rows) { $files += @(Get-CatalogFiles $r.Guid | ForEach-Object { $_ | Add-Member -NotePropertyName Guid -NotePropertyValue $r.Guid -PassThru | Add-Member -NotePropertyName Title -NotePropertyValue $r.Title -PassThru }) }
    if ($p.kb -eq 'KB5138063') { $x = @($files | Where-Object { $_.FileName -match 'x64|amd64' }); if ($x) { $files = $x } }
    $hit = [pscustomobject]@{ Title = $rows[0].Title; Guid = $rows[0].Guid; Products = $rows[0].Products; Date = $rows[0].Date; Files = $files }
    $hit | ConvertTo-Json -Depth 5 | Set-Content $infoFile -Encoding UTF8
  }
  Say "   catalog: $($hit.Title) | $($hit.Products) | $($hit.Date)"
  foreach ($f in $files) {
    $dest = Join-Path $dir $f.FileName
    $verified = $false
    if (Test-Path $dest) { $d = Test-CatalogDigest $dest $f; if ($d -ne $false) { $verified = $true; Say "   present: $($f.FileName)" } }
    if (-not $verified) {
      if ($SkipDownload) { Say "   !! missing $($f.FileName) (SkipDownload)" Red; [void]$problems.Add("$($p.kb): $($f.FileName) missing"); continue }
      Say "   downloading $($f.FileName) ..."
      Save-File $f.Url $dest
    }
    $digestOk = Test-CatalogDigest $dest $f
    $sig = Get-AuthenticodeSignature -FilePath $dest
    $signer = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { '' }
    $sigOk = ($sig.Status -eq 'Valid' -and $signer -match 'O=Microsoft Corporation')
    $sha = Get-Hash $dest SHA256
    $len = (Get-Item $dest).Length
    $state = if ($digestOk -eq $false) { 'DIGEST-MISMATCH' } elseif (-not $sigOk) { "SIGNATURE-$($sig.Status)" } else { 'OK' }
    $color = if ($state -eq 'OK') { 'Green' } else { 'Red' }
    Say ("   {0}: {1:N1} MB  sha256={2}  catalogDigest={3}  signature={4}" -f $state, ($len / 1MB), $sha.Substring(0, 16), $digestOk, $sig.Status) $color
    if ($state -ne 'OK') { [void]$problems.Add("$($p.kb): $($f.FileName) $state") }
    [void]$manifest.Add([pscustomobject]@{
      Id = $p.id; KB = $p.kb; OS = ($p.os -join ';'); Type = $p.type; DotNet = $p.dotnet; Released = $p.released
      SupersededBy = $p.supersededBy; FixedBuild = $p.fixedBuild; CVEs = ($p.cves -join '; '); Note = $p.note
      CatalogTitle = $hit.Title; CatalogProducts = $hit.Products; CatalogGuid = $f.Guid
      File = (Join-Path $rel $f.FileName); FileName = $f.FileName; SizeBytes = $len; SHA256 = $sha
      CatalogDigestMatch = $digestOk; Signature = [string]$sig.Status; Signer = $signer; Verified = $state })
  }
}

# ---------------------------------------------------------------- stage static content + docs
Say "== Staging scripts and documentation" Cyan
foreach ($o in $cfg.operatingSystems) { New-Item -ItemType Directory -Force -Path (Join-Path $Stage $o.folder) | Out-Null }
foreach ($s in 'Windows_Server_2012', 'Windows_Server_2012_R2') { foreach ($sub in 'Security_Updates', 'DotNet', 'IIS_Mitigations') { New-Item -ItemType Directory -Force -Path (Join-Path $Stage "$s\$sub") | Out-Null } }
foreach ($s in 'Windows_Server_2016', 'Windows_Server_2019', 'Windows_Server_2022', 'Windows_Server_2025') { foreach ($sub in 'Windows_Updates', 'DotNet', 'IIS') { New-Item -ItemType Directory -Force -Path (Join-Path $Stage "$s\$sub") | Out-Null } }
Copy-Item (Join-Path $Static '*') $Stage -Recurse -Force
# CRLF line endings for everything text (cmd.exe labels and the Server 2016 Notepad need them)
foreach ($t in Get-ChildItem $Stage -Recurse -File -Include *.txt, *.cmd, *.ps1, *.csv -ErrorAction SilentlyContinue | Where-Object { $_.FullName -notmatch '\\KB\d+\\' }) {
  $raw = [IO.File]::ReadAllText($t.FullName); $fixed = ($raw -replace "`r`n", "`n") -replace "`n", "`r`n"
  $enc = if ($t.Extension -eq '.cmd') { New-Object Text.ASCIIEncoding } else { New-Object Text.UTF8Encoding($true) }   # no BOM in .cmd
  if ($fixed -ne $raw -or $t.Extension -eq '.cmd') { [IO.File]::WriteAllText($t.FullName, $fixed, $enc) }
}
Copy-Item $PackagesFile (Join-Path $Stage 'Scripts\packages.json') -Force
$docs = Join-Path $Stage 'Documentation'; New-Item -ItemType Directory -Force -Path $docs | Out-Null
foreach ($s in 'Windows_Server_2012', 'Windows_Server_2012_R2') {
  Copy-Item (Join-Path $Static 'Documentation\Windows_Server_2012_Unsupported.txt') (Join-Path $Stage "$s\IIS_Mitigations\READ_ME_FIRST.txt") -Force
  Remove-Item (Join-Path $Stage "$s\IIS_Mitigations\Assess-IISExposure.ps1") -Force -ErrorAction SilentlyContinue   # lives in \Scripts only
  Set-Content (Join-Path $Stage "$s\Security_Updates\NO_MICROSOFT_PACKAGE.txt") "No Microsoft package exists for CVE-2026-142748, CVE-2026-105519 or CVE-2026-145705 on this OS (Extended Security Updates ended October 2026; MSRC December 2026 data lists no fix for it).`r`nSee ..\IIS_Mitigations\READ_ME_FIRST.txt" -Encoding ASCII
  Set-Content (Join-Path $Stage "$s\DotNet\NO_MICROSOFT_PACKAGE.txt") "No .NET Framework security update for CVE-2026-142748 is published for this OS. See ..\IIS_Mitigations\READ_ME_FIRST.txt" -Encoding ASCII
}
$manifest | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $Stage 'Scripts\manifest.json') -Encoding UTF8
$manifest | Select-Object KB, Id, OS, Type, DotNet, Released, SupersededBy, FixedBuild, CVEs, CatalogTitle, CatalogProducts, File, SizeBytes, SHA256, CatalogDigestMatch, Signature, Signer, Verified, Note |
  Export-Csv (Join-Path $docs 'KB_Inventory.csv') -NoTypeInformation -Encoding UTF8
$cveRows = foreach ($c in $cfg.cves) {
  foreach ($p in ($cfg.packages | Where-Object { ($_.cves -join ' ') -match $c.id })) {
    foreach ($os in $p.os) {
      $fb = if ($c.kind -eq 'os') { $c.fixedBuild.$os } else { '' }
      [pscustomobject]@{ CVE = $c.id; Nickname = $c.nickname; Title = $c.title; Severity = $c.severity; CVSS = $c.cvss; ExploitedInTheWild = $c.exploited
        OS = $osByKey[$os].name; KB = $p.kb; PackageType = $p.type; DotNet = $p.dotnet; FixedOSBuild = $fb; SupersededBy = $p.supersededBy; Exposure = $c.exposure }
    }
  }
  foreach ($os in 'WS2012', 'WS2012R2') {
    [pscustomobject]@{ CVE = $c.id; Nickname = $c.nickname; Title = $c.title; Severity = $c.severity; CVSS = $c.cvss; ExploitedInTheWild = $c.exploited
      OS = $osByKey[$os].name; KB = 'NONE'; PackageType = 'No Microsoft fix - mitigation only'; DotNet = ''; FixedOSBuild = ''; SupersededBy = ''; Exposure = $c.exposure }
  }
}
$cveRows | Export-Csv (Join-Path $docs 'CVE_Mapping.csv') -NoTypeInformation -Encoding UTF8
$sums = $manifest | ForEach-Object { "{0} *{1}" -f $_.SHA256.ToLower(), ($_.File -replace '\\', '/') }
Set-Content (Join-Path $docs 'Checksums_SHA256.txt') -Value (@("# SHA-256 of every Microsoft package on this media. Generated {0:yyyy-MM-dd HH:mm}." -f (Get-Date)) + $sums) -Encoding ASCII
Say ("   {0} package files staged, {1:N2} GB" -f $manifest.Count, (($manifest | Measure-Object SizeBytes -Sum).Sum / 1GB))

if ($problems.Count) { Say "== VERIFICATION PROBLEMS:" Red; $problems | ForEach-Object { Say "   $_" Red }; if (-not $SkipIso) { throw "Not building the ISO: fix the problems above first." } }
if ($SkipIso) { Say "Done (ISO skipped). Staging folder: $Stage" Green; return }

# ---------------------------------------------------------------- ISO
$Iso = Join-Path $OutputRoot $IsoName
if (Test-Path $Iso) { Remove-Item $Iso -Force }
$need = (Get-ChildItem $Stage -Recurse -File | Measure-Object Length -Sum).Sum
$free = (Get-PSDrive ((Split-Path $Iso -Qualifier).TrimEnd(':'))).Free
if ($free -lt $need * 1.05) { throw ("Not enough space for the ISO: need {0:N1} GB, free {1:N1} GB" -f ($need / 1GB), ($free / 1GB)) }
$oscdimg = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\*\Assessment and Deployment Kit\Deployment Tools\amd64\Oscdimg\oscdimg.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
Say ("== Building ISO {0} ({1:N2} GB) with {2}" -f $Iso, ($need / 1GB), $(if ($oscdimg) { 'oscdimg' } else { 'IMAPI2 (built into Windows)' })) Cyan
if ($oscdimg) {
  & $oscdimg.FullName -u2 -udfver102 -h -m "-l$VolumeLabel" $Stage $Iso | Out-Null
  if ($LASTEXITCODE) { throw "oscdimg failed ($LASTEXITCODE)" }
} else {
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
  $fsi = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
  $fsi.FileSystemsToCreate = 4            # UDF only: long file names, files > 4 GB, read by Windows and VMware
  $fsi.UDFRevision = 0x102
  $fsi.FreeMediaBlocks = 0                # no media size limit
  $fsi.VolumeName = $VolumeLabel
  $fsi.Root.AddTree($Stage, $false)
  $img = $fsi.CreateResultImage()
  [IsoWriter]::Write($img.ImageStream, $Iso, $img.BlockSize, $img.TotalBlocks)
  [void][Runtime.InteropServices.Marshal]::ReleaseComObject($fsi)
}
Say ("   ISO written: {0:N2} GB" -f ((Get-Item $Iso).Length / 1GB)) Green
Set-Content "$Iso.sha256" ("{0} *{1}" -f (Get-Hash $Iso SHA256).ToLower(), $IsoName) -Encoding ASCII

# ---------------------------------------------------------------- mount test
if (-not $SkipMountTest) {
  Say "== Mount test" Cyan
  $di = Mount-DiskImage -ImagePath $Iso -PassThru
  try {
    Start-Sleep 2
    $drv = ($di | Get-Volume).DriveLetter
    $bad = 0
    foreach ($m in $manifest) { $f = "${drv}:\$($m.File)"; if (-not (Test-Path $f) -or (Get-Hash $f SHA256) -ne $m.SHA256) { $bad++; Say "   !! $($m.File) missing or hash differs on ISO" Red } }
    foreach ($s in 'README.txt', 'START-HERE.cmd', 'Scripts\Install-OfflineUpdates.ps1', 'Scripts\Verify-CVE-Remediation.ps1', 'Scripts\manifest.json', 'Documentation\KB_Inventory.csv') { if (-not (Test-Path "${drv}:\$s")) { $bad++; Say "   !! $s missing on ISO" Red } }
    if ($bad) { throw "Mount test failed: $bad problem(s)" }
    Say "   ISO mounts as ${drv}: and all $($manifest.Count) packages re-hash correctly" Green
  } finally { Dismount-DiskImage -ImagePath $Iso | Out-Null }
}
Say "DONE: $Iso" Green
