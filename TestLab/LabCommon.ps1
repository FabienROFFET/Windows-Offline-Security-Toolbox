# LabCommon.ps1 - helpers for the toolbox Hyper-V test lab (host side).
$script:LabRoot = $PSScriptRoot
$script:LabLog  = Join-Path $PSScriptRoot ("lab-{0:yyyyMMdd}.log" -f (Get-Date))

function Lab([string]$m, [string]$lvl = 'INFO') {
    $l = '{0:HH:mm:ss} [{1}] {2}' -f (Get-Date), $lvl, $m
    $c = switch ($lvl) { 'OK' { 'Green' } 'WARN' { 'Yellow' } 'FAIL' { 'Red' } 'PASS' { 'Green' } 'STEP' { 'Cyan' } default { 'Gray' } }
    Write-Host $l -ForegroundColor $c
    Add-Content -Path $script:LabLog -Value $l
}

function Get-LabCredential {
    # Local test VMs only: a random Administrator password generated once and kept in TestLab\lab-credentials.txt
    $f = Join-Path $script:LabRoot 'lab-credentials.txt'
    if (-not (Test-Path $f)) {
        $chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789'.ToCharArray()
        $rng = New-Object Security.Cryptography.RNGCryptoServiceProvider; $b = New-Object byte[] 18; $rng.GetBytes($b)
        $pw = 'Tb!' + (-join ($b | ForEach-Object { $chars[$_ % $chars.Length] })) + '9a'
        Set-Content -Path $f -Value "# Test-lab VMs only (TB-*). Local Administrator password:`r`n$pw" -Encoding ASCII
    }
    $pw = (Get-Content $f | Where-Object { $_ -notmatch '^#' } | Select-Object -First 1).Trim()
    New-Object Management.Automation.PSCredential ('Administrator', (ConvertTo-SecureString $pw -AsPlainText -Force))
}

function Get-WimImageNames([string]$WimPath) {
    # Reads the XML metadata at the end of a WIM/ESD without DISM (no elevation needed).
    $fs = [IO.File]::OpenRead($WimPath)
    try {
        $br = New-Object IO.BinaryReader($fs)
        $fs.Position = 72; $sizeBytes = $br.ReadBytes(8); $size = [BitConverter]::ToInt64(($sizeBytes[0..6] + [byte]0), 0)
        $offset = $br.ReadInt64()
        $fs.Position = $offset; $xmlBytes = $br.ReadBytes([int]$size)
    } finally { $fs.Close() }
    [xml]$x = [Text.Encoding]::Unicode.GetString($xmlBytes).TrimStart([char]0xFEFF)
    foreach ($i in $x.WIM.IMAGE) { [pscustomobject]@{ Index = [int]$i.INDEX; Name = $i.NAME; Build = "$($i.WINDOWS.VERSION.BUILD).$($i.WINDOWS.VERSION.SPBUILD)" } }
}

function New-SmallIso([string]$SourceDir, [string]$IsoPath, [string]$Label) {
    if (-not ('LabIsoWriter' -as [type])) {
        Add-Type -TypeDefinition @'
using System; using System.IO; using System.Runtime.InteropServices; using System.Runtime.InteropServices.ComTypes;
public static class LabIsoWriter {
  public static void Write(object stream, string path, int blockSize, int totalBlocks) {
    IStream s = (IStream)stream; byte[] buf = new byte[blockSize * 512]; IntPtr pcb = Marshal.AllocHGlobal(8);
    try { using (FileStream fs = File.Create(path)) {
      long remaining = (long)totalBlocks * blockSize;
      while (remaining > 0) { int want = (int)Math.Min(buf.Length, remaining); s.Read(buf, want, pcb); int got = Marshal.ReadInt32(pcb); if (got <= 0) break; fs.Write(buf, 0, got); remaining -= got; } } }
    finally { Marshal.FreeHGlobal(pcb); } } }
'@
    }
    $fsi = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
    $fsi.FileSystemsToCreate = 3   # ISO9660 + Joliet: read by Windows Setup / WinPE
    $fsi.VolumeName = $Label
    $fsi.Root.AddTree($SourceDir, $false)
    $img = $fsi.CreateResultImage()
    [LabIsoWriter]::Write($img.ImageStream, $IsoPath, $img.BlockSize, $img.TotalBlocks)
}

function Send-VMKeyPresses([string]$VMName, [int]$Seconds = 25) {
    # Answers "Press any key to boot from CD or DVD" by typing Enter through the Hyper-V synthetic keyboard.
    $cs = Get-CimInstance -Namespace root\virtualization\v2 -ClassName Msvm_ComputerSystem -Filter "ElementName='$VMName'"
    $end = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $end) {
        $kb = Get-CimAssociatedInstance -InputObject $cs -ResultClassName Msvm_Keyboard -ErrorAction SilentlyContinue
        if ($kb) { try { Invoke-CimMethod -InputObject $kb -MethodName TypeKey -Arguments @{ keyCode = [uint32]0x0D } | Out-Null } catch { } }
        Start-Sleep -Milliseconds 700
    }
}

function Wait-VMPowerShellDirect([string]$VMName, $Credential, [int]$TimeoutMinutes = 60) {
    $end = (Get-Date).AddMinutes($TimeoutMinutes); $n = 0
    while ((Get-Date) -lt $end) {
        try {
            $r = Invoke-Command -VMName $VMName -Credential $Credential -ScriptBlock { $env:COMPUTERNAME } -ErrorAction Stop
            if ($r) { Lab "PowerShell Direct is up on $VMName ($r)"; return }
        } catch { }
        $n++; if ($n % 10 -eq 0) { Lab "  still waiting for $VMName ($([int](($end - (Get-Date)).TotalMinutes)) min left)" }
        Start-Sleep 30
    }
    throw "Timed out waiting for PowerShell Direct on $VMName"
}

function Wait-VMRestart([string]$VMName, $Credential, [datetime]$After, [int]$TimeoutMinutes = 60) {
    # waits until the guest reports a boot time later than $After (i.e. it really restarted)
    $end = (Get-Date).AddMinutes($TimeoutMinutes)
    while ((Get-Date) -lt $end) {
        Start-Sleep 30
        try {
            $boot = Invoke-Command -VMName $VMName -Credential $Credential -ScriptBlock { (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime() } -ErrorAction Stop
            if ($boot -gt $After.ToUniversalTime()) {
                # servicing can reboot the guest several times: wait until the boot time stays the same for 2 minutes
                Start-Sleep 120
                $boot2 = Invoke-Command -VMName $VMName -Credential $Credential -ScriptBlock { (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime() } -ErrorAction Stop
                if ($boot2 -eq $boot) { Lab "$VMName restarted (boot $boot UTC, stable)"; return }
                Lab "$VMName restarted again (boot $boot2 UTC), waiting for it to settle"
            }
        } catch { }
    }
    throw "Timed out waiting for $VMName to restart"
}

function Grant-VMFileAccess([string]$VMName, [string]$Path) {
    # A rebuilt ISO is a new file: give the VM (and the Hyper-V VM capability) read access again, as Hyper-V does on attach.
    $id = (Get-VM -Name $VMName).VMId.Guid.ToUpper()
    & icacls.exe $Path /grant '*S-1-15-3-1024-2268835264-3721307629-241982045-173645152-1490879176-104643441-2915960892-1612460704:(R)' "NT VIRTUAL MACHINE\${id}:(R)" | Out-Null
}
