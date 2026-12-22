<#
.SYNOPSIS
  Read-only exposure assessment for IIS / ASP.NET / HTTP.sys. Mainly for machines that cannot be patched
  (Windows Server 2012 / 2012 R2), but it works on any version.

.DESCRIPTION
  Changes NOTHING. It lists what is exposed (sites, bindings, Forms authentication / URL authorization,
  HTTP.sys listeners, inbound firewall rules on web ports) and prints MITIGATION commands as text,
  for the administrator to review and run by hand if approved. A mitigation reduces exposure; it is NOT a fix.
#>
[CmdletBinding()] param([string]$OutputPath)
. (Join-Path $PSScriptRoot 'ToolboxCommon.ps1')
$os = Get-ToolboxOS; $net = Get-DotNetInfo; $iis = Get-IISInfo
$out = New-Object System.Collections.ArrayList
function W([string]$t = '', [string]$c = 'Gray') { Write-Host $t -ForegroundColor $c; [void]$out.Add($t) }

W '==============================================================================' Cyan
W ' IIS / ASP.NET / HTTP.sys EXPOSURE ASSESSMENT (read-only)' Cyan
W '==============================================================================' Cyan
W (' {0}  {1}  build {2}  .NET {3}' -f $os.ComputerName, $os.Caption, $os.FullBuild, $net.Summary)
if ($os.Build -in 9200, 9600) { W ' OUT OF SUPPORT: Microsoft published no fix for CVE-2026-142748 / -105519 / -145705 on this OS.' Red }
W ''
W ' 1. IIS sites and bindings' Cyan
if (-not $iis.Installed) { W '    IIS is not installed.' Green }
foreach ($s in $iis.Sites) { W ('    "{0}"  {1}   ({2})' -f $s.Name, $s.Bindings, $s.Paths) }
W ''
W ' 2. Forms authentication / URL authorization (precondition for CVE-2026-105519)' Cyan
if ($iis.FormsOrUrlAuthz) { foreach ($f in $iis.FormsOrUrlAuthz) { W ('    [{0}] {1}  Forms={2} UrlAuthz={3}' -f $f.Site, $f.File, $f.FormsAuth, $f.UrlAuthorization) Yellow } }
elseif ($iis.Installed) { W '    None found in site web.config files (application-level config only).' Green }
$ah = "$env:windir\System32\inetsrv\config\applicationHost.config"
if (Test-Path $ah) {
    $t = Get-Content $ah -Raw
    if ($t -match '<authentication[^>]+mode\s*=\s*"Forms"') { W '    applicationHost.config sets Forms authentication.' Yellow }
    if ($t -match 'allowDoubleEscaping\s*=\s*"true"') { W '    Request filtering: allowDoubleEscaping="true" somewhere (weakens path normalization).' Yellow }
}
W ''
W ' 3. HTTP.sys listeners (surface for CVE-2026-145705)' Cyan
if ($iis.HttpSysUrls) { foreach ($u in $iis.HttpSysUrls) { W "    $u" } } else { W '    none found' }
W ''
W ' 4. Inbound firewall rules on 80 / 443 / 5985 / 5986 / 8530 / 8531' Cyan
$fw = @()
try {
    $fw = @(netsh advfirewall firewall show rule name=all dir=in | Out-String) -split '(\r?\n){2,}' | Where-Object { $_ -match 'Enabled:\s+Yes' -and $_ -match 'Action:\s+Allow' -and $_ -match 'LocalPort:\s+.*\b(80|443|5985|5986|8530|8531)\b' }
} catch { }
if ($fw) { foreach ($r in $fw) { $n = if ($r -match 'Rule Name:\s+(.+)') { $matches[1].Trim() } else { '?' }; $ra = if ($r -match 'RemoteIP:\s+(.+)') { $matches[1].Trim() } else { '?' }; $lp = if ($r -match 'LocalPort:\s+(.+)') { $matches[1].Trim() } else { '?' }; W ('    "{0}"  ports {1}  from {2}' -f $n, $lp, $ra) $(if ($ra -eq 'Any') { 'Yellow' } else { 'Gray' }) } }
else { W '    no matching enabled allow rules found (or the firewall output could not be parsed)' }
W ''
W '==============================================================================' Cyan
W ' MITIGATIONS - NOT FIXES. Nothing below has been executed. Review, get approval, test.' Cyan
W '==============================================================================' Cyan
W ' A. Restrict who can reach the web server (most effective). Example: allow HTTPS only from 10.0.0.0/8:'
W '      netsh advfirewall firewall add rule name="IIS HTTPS trusted only" dir=in action=allow protocol=TCP localport=443 remoteip=10.0.0.0/8'
W '      then disable the broad "World Wide Web Services (HTTP/HTTPS Traffic-In)" rules:'
W '      netsh advfirewall firewall set rule group="World Wide Web Services (HTTP)" new enable=no'
W '      netsh advfirewall firewall set rule group="Secure World Wide Web Services (HTTPS)" new enable=no'
W ' B. Put the site behind a reverse proxy / WAF that normalizes paths and enforces authentication before IIS.'
W ' C. Do not rely only on IIS URL authorization / Forms auth for access control; enforce it in the application too.'
W ' D. Keep request filtering strict (default allowDoubleEscaping=false):'
W '      %windir%\system32\inetsrv\appcmd.exe set config -section:system.webServer/security/requestFiltering /allowDoubleEscaping:false'
W ' E. Limit WinRM (5985/5986) and other HTTP.sys listeners to management networks.'
W ' F. If the site is not needed: stop it (administrator decision only):'
W '      %windir%\system32\inetsrv\appcmd.exe stop site /site.name:"<site name>"'
W ' G. Real remediation: migrate the workload to Windows Server 2019/2022/2025 and patch with this toolbox.'
W '    (Third-party micropatch vendors may offer end-of-life fixes: evaluate them yourself; not part of this toolbox.)'
if ($OutputPath) { New-Item -ItemType Directory -Force -Path $OutputPath | Out-Null; $out | Set-Content (Join-Path $OutputPath ("{0}_IIS-Exposure_{1:yyyyMMdd-HHmmss}.txt" -f $os.ComputerName, (Get-Date))) -Encoding UTF8 }
else {
    $d = Join-Path $script:DataRoot 'Reports'; New-Item -ItemType Directory -Force -Path $d | Out-Null
    $f = Join-Path $d ("{0}_IIS-Exposure_{1:yyyyMMdd-HHmmss}.txt" -f $os.ComputerName, (Get-Date)); $out | Set-Content $f -Encoding UTF8; Write-Host " Saved: $f" -ForegroundColor Cyan
}
