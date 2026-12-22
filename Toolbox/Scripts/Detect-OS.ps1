<#
.SYNOPSIS  Read-only: shows OS, build, architecture, .NET Framework, IIS / ASP.NET and HTTP.sys listeners, and which toolbox folder applies.
#>
[CmdletBinding()] param([switch]$PassThru)
. (Join-Path $PSScriptRoot 'ToolboxCommon.ps1')
$cfg = Get-ToolboxConfig
$os = Get-ToolboxOS; $net = Get-DotNetInfo; $iis = Get-IISInfo
$info = if ($os.ToolboxKey) { Get-OSKeyInfo $cfg $os.ToolboxKey } else { $null }
Write-Host ''
Write-Host ' MACHINE' -ForegroundColor Cyan
Write-Host (' Computer     : {0}' -f $os.ComputerName)
Write-Host (' OS           : {0}{1}' -f $os.Caption, $(if ($os.ServerCore) { ' (Server Core)' } else { '' }))
Write-Host (' Build        : {0}   ({1})' -f $os.FullBuild, $(if ($os.DisplayVersion) { $os.DisplayVersion } else { 'n/a' }))
Write-Host (' Architecture : {0}' -f $os.Architecture)
Write-Host (' Last boot    : {0}' -f $os.LastBoot)
if ($info) {
    $col = if ($info.supported) { 'Green' } else { 'Red' }
    Write-Host (' Toolbox      : {0}  -> folder {1}  {2}' -f $info.name, $info.folder, $(if ($info.supported) { '(Microsoft fixes available)' } else { '(OUT OF SUPPORT: no Microsoft fix, mitigations only)' })) -ForegroundColor $col
} else { Write-Host ' Toolbox      : this OS is NOT covered by the toolbox' -ForegroundColor Red }
if ($os.Architecture -ne 'x64') { Write-Host ' WARNING: toolbox packages are x64 only.' -ForegroundColor Red }
Write-Host ''
Write-Host ' .NET FRAMEWORK' -ForegroundColor Cyan
Write-Host (' Installed    : {0}   (4.x release key {1})' -f $(if ($net.Summary) { $net.Summary } else { 'none' }), $net.Release)
Write-Host (' File builds  : 4.x {0}   3.5 {1}' -f $net.V4FileBuild, $(if ($net.V35FileBuild) { $net.V35FileBuild } else { '-' }))
Write-Host ''
Write-Host ' IIS / ASP.NET / HTTP.sys' -ForegroundColor Cyan
if ($iis.Installed) {
    Write-Host (' IIS          : {0}  W3SVC {1}  ASP.NET 4.x feature: {2}' -f $iis.Version, $iis.ServiceState, $iis.AspNet45)
    foreach ($s in $iis.Sites) { Write-Host ('   site "{0}"  {1}' -f $s.Name, $s.Bindings) }
    if ($iis.FormsOrUrlAuthz) { Write-Host (' Forms auth / URL authorization found in {0} web.config file(s) (CVE-2026-105519 exploitation precondition):' -f @($iis.FormsOrUrlAuthz).Count) -ForegroundColor Yellow
        foreach ($f in $iis.FormsOrUrlAuthz) { Write-Host ('   {0}' -f $f.File) -ForegroundColor Yellow } }
} else { Write-Host ' IIS          : not installed' }
if ($iis.HttpSysUrls) { Write-Host ' HTTP.sys URL registrations (CVE-2026-145705 surface):'; foreach ($u in $iis.HttpSysUrls) { Write-Host "   $u" } }
Write-Host ''
if ($PassThru) { New-Object psobject -Property @{ OS = $os; DotNet = $net; IIS = $iis; Toolbox = $info } }
