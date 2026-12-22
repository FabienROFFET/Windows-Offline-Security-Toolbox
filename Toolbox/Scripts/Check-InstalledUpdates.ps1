<#
.SYNOPSIS  Read-only: lists the toolbox KBs for this OS, whether each is installed, and what the installer would do.
#>
[CmdletBinding()] param()
. (Join-Path $PSScriptRoot 'ToolboxCommon.ps1')
$cfg = Get-ToolboxConfig; $manifest = Get-ToolboxManifest
$os = Get-ToolboxOS; $net = Get-DotNetInfo; $kbs = Get-InstalledKBs; $pending = @(Test-PendingReboot)
Write-Host ''
Write-Host (' {0}  {1}  build {2}  .NET {3}' -f $os.ComputerName, $os.Caption, $os.FullBuild, $net.Summary) -ForegroundColor Cyan
if ($pending) { Write-Host (' Restart pending: {0}' -f ($pending -join ', ')) -ForegroundColor Yellow }
if (-not $os.ToolboxKey) { Write-Host ' OS not covered by this toolbox.' -ForegroundColor Red; return }
$info = Get-OSKeyInfo $cfg $os.ToolboxKey
if (-not $info.supported) { Write-Host " $($info.name): no Microsoft package exists for these CVEs (out of support)." -ForegroundColor Red; return }
$plan = @(Select-ApplicablePackages -Config $cfg -Manifest $manifest -OS $os -DotNet $net -InstalledKBs $kbs)
$out = foreach ($p in $plan) {
    New-Object psobject -Property ([ordered]@{ KB = $p.KB; Type = $p.Type; Released = $p.Package.released; Installed = [bool]$kbs[$p.KB]
        SupersededBy = $p.Package.supersededBy; Plan = $p.Action; Reason = $p.Reason })
}
$out | Format-Table -AutoSize -Wrap
Write-Host ' Other recent updates on this machine:' -ForegroundColor Cyan
Get-HotFix -ErrorAction SilentlyContinue | Sort-Object { $_.InstalledOn } -Descending | Select-Object -First 8 HotFixID, Description, InstalledOn | Format-Table -AutoSize
