@echo off
setlocal
title Offline Security Toolbox 2026 - NemesIIS / IIS / HTTP.sys
set "S=%~dp0Scripts"
set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -ExecutionPolicy Bypass -File"

net session >nul 2>&1
if errorlevel 1 (
  echo.
  echo  Please right-click START-HERE.cmd and choose "Run as administrator".
  echo.
  pause
  exit /b 5
)

:menu
cls
echo  ============================================================================
echo   WINDOWS OFFLINE SECURITY TOOLBOX 2026
echo   CVE-2026-142748 (.NET/ASP.NET "NemesIIS")  CVE-2026-105519 (IIS RCE)
echo   CVE-2026-145705 (HTTP.sys "IIS2Bleed")
echo  ============================================================================
echo.
echo   1  Detect this machine (OS, .NET, IIS)                     read-only
echo   2  Show which updates apply / are installed                read-only
echo   3  DRY RUN of the installation                             read-only
echo   4  INSTALL the updates for this machine (asks to confirm)
echo   5  Verify CVE remediation + write report                   read-only
echo   6  IIS exposure assessment + mitigations (2012 / 2012 R2)  read-only
echo   7  Open the reports folder
echo   Q  Quit
echo.
set "c="
set /p c=" Choice: "
if /i "%c%"=="1" %PS% "%S%\Detect-OS.ps1" & pause & goto menu
if /i "%c%"=="2" %PS% "%S%\Check-InstalledUpdates.ps1" & pause & goto menu
if /i "%c%"=="3" %PS% "%S%\Install-OfflineUpdates.ps1" -DryRun & pause & goto menu
if /i "%c%"=="4" %PS% "%S%\Install-OfflineUpdates.ps1" -Install -Restart & pause & goto menu
if /i "%c%"=="5" %PS% "%S%\Verify-CVE-Remediation.ps1" & pause & goto menu
if /i "%c%"=="6" %PS% "%S%\Assess-IISExposure.ps1" & pause & goto menu
if /i "%c%"=="7" (if not exist "%ProgramData%\OfflineSecurityToolbox\Reports" mkdir "%ProgramData%\OfflineSecurityToolbox\Reports") & start "" explorer "%ProgramData%\OfflineSecurityToolbox\Reports" & goto menu
if /i "%c%"=="q" exit /b 0
goto menu
