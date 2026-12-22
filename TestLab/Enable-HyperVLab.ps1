# Run ONCE in an elevated PowerShell (Run as administrator), then restart the PC.
# 1. Enables Hyper-V.  2. Adds the current user to "Hyper-V Administrators" so the lab
#    scripts can create and drive the test VMs without elevation.
$ErrorActionPreference = 'Stop'
$user = "$env:USERDOMAIN\$env:USERNAME"
Write-Host "Enabling Hyper-V ..." -ForegroundColor Cyan
$r = Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All -All -NoRestart
Write-Host ("Hyper-V enabled. Restart needed: {0}" -f $r.RestartNeeded) -ForegroundColor Green
try {
    $g = Get-LocalGroup -SID 'S-1-5-32-578' -ErrorAction Stop
    if (-not (Get-LocalGroupMember -Group $g | Where-Object Name -eq $user)) { Add-LocalGroupMember -Group $g -Member $user }
    Write-Host "$user is in '$($g.Name)'." -ForegroundColor Green
} catch {
    Write-Host "The 'Hyper-V Administrators' group appears only after the restart. After restarting, run this script once more." -ForegroundColor Yellow
}
Write-Host "Now restart the PC (Start > Power > Restart)." -ForegroundColor Yellow
Read-Host 'Press Enter to close'
