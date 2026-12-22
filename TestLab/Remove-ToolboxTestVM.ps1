# Removes a test VM created by New-ToolboxTestVM.ps1, with its checkpoints and disk files (TB-* lab VMs only).
[CmdletBinding()] param([Parameter(Mandatory)][ValidatePattern('^TB-')][string]$Name)
. (Join-Path $PSScriptRoot 'LabCommon.ps1')
$vm = Get-VM -Name $Name -ErrorAction SilentlyContinue
if ($vm) { Stop-VM -VM $vm -TurnOff -Force -ErrorAction SilentlyContinue; Remove-VM -VM $vm -Force; Lab "VM $Name removed" }
$dir = Join-Path $PSScriptRoot "VMs\$Name"
if (Test-Path $dir) { Remove-Item $dir -Recurse -Force; Lab "Files removed: $dir" }
