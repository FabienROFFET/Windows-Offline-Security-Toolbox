<#
.SYNOPSIS
  Creates an offline Hyper-V test VM (no network adapter) and installs Windows Server on it unattended,
  then attaches the toolbox ISO as a DVD drive (like a VMware ESXi virtual CD) and takes a "clean" checkpoint.

  Needs: Hyper-V enabled, and the user in "Hyper-V Administrators" (or elevated). No ADK needed:
  the answer file is put on a small ISO built with IMAPI2; the "Press any key to boot from CD" prompt
  is answered by sending keystrokes through the Hyper-V WMI keyboard.

.EXAMPLE
  .\New-ToolboxTestVM.ps1 -Name TB-WS2025 -InstallIso .\ISO\WS2025_EVAL_x64_en-us_26100.1742.iso
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Name,
    [Parameter(Mandatory)][string]$InstallIso,
    [string]$ToolboxIso = (Join-Path $PSScriptRoot '..\Output\Windows_Offline_Security_Toolbox_2026.iso'),
    [string]$ImageNamePattern = 'SERVERSTANDARDCORE$',      # WIM internal name: Server Core, Standard edition
    [string]$VMRoot = (Join-Path $PSScriptRoot 'VMs'),
    [int64]$MemoryBytes = 4GB,
    [int]$Cpu = 4,
    [int64]$DiskBytes = 60GB,
    [int]$InstallTimeoutMinutes = 60
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'LabCommon.ps1')

$InstallIso = (Resolve-Path $InstallIso).Path
$ToolboxIso = (Resolve-Path $ToolboxIso).Path
if (Get-VM -Name $Name -ErrorAction SilentlyContinue) { throw "VM $Name already exists. Remove it first: .\Remove-ToolboxTestVM.ps1 -Name $Name" }
$vmDir = Join-Path $VMRoot $Name
New-Item -ItemType Directory -Force -Path $vmDir | Out-Null
$cred = Get-LabCredential

# ---------------------------------------------------------------- pick the image in install.wim
Lab "Reading the image list from $InstallIso"
$di = Mount-DiskImage -ImagePath $InstallIso -PassThru
try {
    Start-Sleep 2
    $drv = ($di | Get-Volume).DriveLetter
    $wim = @("${drv}:\sources\install.wim", "${drv}:\sources\install.esd") | Where-Object { Test-Path $_ } | Select-Object -First 1
    $images = Get-WimImageNames $wim
} finally { Dismount-DiskImage -ImagePath $InstallIso | Out-Null }
$images | ForEach-Object { Lab ("   index {0}: {1}" -f $_.Index, $_.Name) }
$img = $images | Where-Object { $_.Name -match $ImageNamePattern } | Select-Object -First 1
if (-not $img) { throw "No image matches '$ImageNamePattern'." }
Lab "Installing image $($img.Index): $($img.Name)" 'OK'

# ---------------------------------------------------------------- answer file ISO
$unattend = @"
<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
  <settings pass="windowsPE">
    <component name="Microsoft-Windows-International-Core-WinPE" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <SetupUILanguage><UILanguage>en-US</UILanguage></SetupUILanguage>
      <InputLocale>en-US</InputLocale><SystemLocale>en-US</SystemLocale><UILanguage>en-US</UILanguage><UserLocale>en-US</UserLocale>
    </component>
    <component name="Microsoft-Windows-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <DiskConfiguration>
        <Disk wcm:action="add">
          <DiskID>0</DiskID><WillWipeDisk>true</WillWipeDisk>
          <CreatePartitions>
            <CreatePartition wcm:action="add"><Order>1</Order><Type>EFI</Type><Size>260</Size></CreatePartition>
            <CreatePartition wcm:action="add"><Order>2</Order><Type>MSR</Type><Size>16</Size></CreatePartition>
            <CreatePartition wcm:action="add"><Order>3</Order><Type>Primary</Type><Extend>true</Extend></CreatePartition>
          </CreatePartitions>
          <ModifyPartitions>
            <ModifyPartition wcm:action="add"><Order>1</Order><PartitionID>1</PartitionID><Format>FAT32</Format><Label>System</Label></ModifyPartition>
            <ModifyPartition wcm:action="add"><Order>2</Order><PartitionID>2</PartitionID></ModifyPartition>
            <ModifyPartition wcm:action="add"><Order>3</Order><PartitionID>3</PartitionID><Format>NTFS</Format><Label>Windows</Label><Letter>C</Letter></ModifyPartition>
          </ModifyPartitions>
        </Disk>
      </DiskConfiguration>
      <ImageInstall>
        <OSImage>
          <InstallFrom><MetaData wcm:action="add"><Key>/IMAGE/INDEX</Key><Value>$($img.Index)</Value></MetaData></InstallFrom>
          <InstallTo><DiskID>0</DiskID><PartitionID>3</PartitionID></InstallTo>
        </OSImage>
      </ImageInstall>
      <UserData><AcceptEula>true</AcceptEula><FullName>Lab</FullName><Organization>Lab</Organization></UserData>
    </component>
  </settings>
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <ComputerName>$($Name.Substring(0, [Math]::Min(15, $Name.Length)))</ComputerName>
      <TimeZone>UTC</TimeZone>
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <UserAccounts><AdministratorPassword><Value>$([Security.SecurityElement]::Escape($cred.GetNetworkCredential().Password))</Value><PlainText>true</PlainText></AdministratorPassword></UserAccounts>
      <OOBE><HideEULAPage>true</HideEULAPage><SkipMachineOOBE>true</SkipMachineOOBE><SkipUserOOBE>true</SkipUserOOBE></OOBE>
    </component>
  </settings>
</unattend>
"@
$ansDir = Join-Path $vmDir 'answer'
New-Item -ItemType Directory -Force -Path $ansDir | Out-Null
[IO.File]::WriteAllText((Join-Path $ansDir 'autounattend.xml'), $unattend, (New-Object Text.UTF8Encoding($false)))
$ansIso = Join-Path $vmDir 'answer.iso'
New-SmallIso -SourceDir $ansDir -IsoPath $ansIso -Label 'ANSWER'
Lab "Answer file ISO: $ansIso"

# ---------------------------------------------------------------- VM (generation 2, no network: offline like the real targets)
$vhd = Join-Path $vmDir "$Name.vhdx"
New-VHD -Path $vhd -SizeBytes $DiskBytes -Dynamic | Out-Null
$vm = New-VM -Name $Name -Generation 2 -MemoryStartupBytes $MemoryBytes -VHDPath $vhd -Path $VMRoot
Set-VM -VM $vm -ProcessorCount $Cpu -StaticMemory -AutomaticCheckpointsEnabled $false -CheckpointType Standard
Get-VMNetworkAdapter -VM $vm | Remove-VMNetworkAdapter
Add-VMDvdDrive -VM $vm -Path $InstallIso
Add-VMDvdDrive -VM $vm -Path $ansIso
$dvd = Get-VMDvdDrive -VM $vm | Where-Object Path -eq $InstallIso
Set-VMFirmware -VM $vm -FirstBootDevice $dvd
Set-VMFirmware -VM $vm -EnableSecureBoot On -SecureBootTemplate MicrosoftWindows
Enable-VMIntegrationService -VM $vm -Name 'Guest Service Interface' -ErrorAction SilentlyContinue
Lab "VM $Name created (gen 2, $Cpu vCPU, $([int]($MemoryBytes/1GB)) GB RAM, $([int]($DiskBytes/1GB)) GB dynamic disk, no network)" 'OK'

# ---------------------------------------------------------------- boot + answer the "press any key" prompt
Start-VM -VM $vm
Send-VMKeyPresses -VMName $Name -Seconds 25
Lab "Windows Setup is running unattended (this takes 10-25 minutes)..."
Wait-VMPowerShellDirect -VMName $Name -Credential $cred -TimeoutMinutes $InstallTimeoutMinutes

# ---------------------------------------------------------------- after setup: swap the answer ISO for the toolbox ISO
Get-VMDvdDrive -VMName $Name | Where-Object { $_.Path -eq $ansIso -or $_.Path -eq $InstallIso } | Remove-VMDvdDrive
Add-VMDvdDrive -VMName $Name -Path $ToolboxIso
Start-Sleep 5
$info = Invoke-Command -VMName $Name -Credential $cred -ScriptBlock {
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $dvd = Get-CimInstance Win32_Volume | Where-Object { $_.DriveType -eq 5 -and $_.Label -eq 'WINSEC_TOOLBOX_2026' }
    [pscustomobject]@{ Product = $cv.ProductName; Build = "$($cv.CurrentBuildNumber).$($cv.UBR)"; Install = $cv.InstallationType; ToolboxDrive = $dvd.DriveLetter
                       NetRelease = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue).Release }
}
Lab ("Guest: {0} build {1} ({2}), .NET release {3}, toolbox DVD at {4}" -f $info.Product, $info.Build, $info.Install, $info.NetRelease, $info.ToolboxDrive) 'OK'
Stop-VM -VMName $Name -Force
Checkpoint-VM -Name $Name -SnapshotName 'clean-install'
Start-VM -VMName $Name
Wait-VMPowerShellDirect -VMName $Name -Credential $cred -TimeoutMinutes 10
Lab "Checkpoint 'clean-install' taken. VM ready for tests." 'OK'
