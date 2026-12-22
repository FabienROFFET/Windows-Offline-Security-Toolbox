==============================================================================
 WINDOWS OFFLINE SECURITY TOOLBOX 2026  (December 2026 + out-of-band 10 Dec 2026)
==============================================================================

 Fixes, fully offline (no Internet, WSUS or file share needed):

   CVE-2026-142748  .NET Framework / ASP.NET RCE ("NemesIIS")   Critical 9.8  EXPLOITED
   CVE-2026-105519  IIS RCE / authentication bypass             Critical 8.1  EXPLOITED
   CVE-2026-145705  HTTP.sys information disclosure ("IIS2Bleed") Important 7.5

 All packages are the original Microsoft .msu files from the Microsoft Update
 Catalog. Each one was checked against the catalog digest and has a valid
 Microsoft Authenticode signature. SHA-256 values: Documentation\Checksums_SHA256.txt


 QUICK START (on the VM)
 -----------------------
   1. Attach the ISO to the VM's CD/DVD drive (ESXi / vCenter: Edit Settings >
      CD/DVD drive > Datastore ISO file > Connected).
   2. Open the CD drive, right-click START-HERE.cmd > Run as administrator.
   3. Choose 3 (dry run) to see exactly what will be installed and why.
   4. Choose 4 to install. Restart when asked.
   5. After the restart, the verification runs automatically (3 min after boot).
      Or choose 5. Report: C:\ProgramData\OfflineSecurityToolbox\Reports

   PowerShell instead of the menu (elevated):
     cd D:\Scripts
     powershell -ExecutionPolicy Bypass -File .\Install-OfflineUpdates.ps1            (dry run)
     powershell -ExecutionPolicy Bypass -File .\Install-OfflineUpdates.ps1 -Install
     powershell -ExecutionPolicy Bypass -File .\Verify-CVE-Remediation.ps1


 WHAT GETS INSTALLED  (the installer picks this automatically)
 ------------------------------------------------------------
   OS                   OS update (IIS + HTTP.sys)      .NET (NemesIIS)
   Server 2016          KB5134638 (servicing stack, installed first) + KB5143581 (OOB 10 Dec)
                                                        4.8: KB5137295   3.5/4.6.2-4.7.2: inside KB5143581
   Server 2019          KB5143582 (OOB 10 Dec)          4.7.2: KB5137290  4.8: KB5137289
   Server 2022          KB5143584 (OOB 10 Dec)          4.8: KB5137287    4.8.1: KB5137284
   Server 2025          KB5143580 (OOB 10 Dec)          KB5137282 (3.5 + 4.8.1)
   Server 2012 / R2     NOTHING - no Microsoft fix exists (out of support). See below.
   Windows 10/11 x64    .NET packages only (see Documentation\KB_Inventory.csv)

   The 8 Dec cumulative updates (KB5134786, KB5134640, KB5133464, KB5134635)
   are on the media too, but they are SUPERSEDED by the out-of-band ones and are
   not installed (fallback only: -UseSupersededLCU). The out-of-band update
   already contains the 8 Dec fixes: ONE restart.
   The "combined" .NET packages (KB5139772, KB5139776, KB5139773, KB5139806)
   are catalog containers; the installer uses the matching per-version package.


 WINDOWS SERVER 2012 / 2012 R2
 -----------------------------
   Microsoft has published NO update for these CVEs on 2012 / 2012 R2.
   Nothing on this media can fix them there. What you get is:
     - Windows_Server_2012*\IIS_Mitigations\READ_ME_FIRST.txt  (mitigations,
       clearly NOT fixes)
     - Scripts\Assess-IISExposure.ps1 (menu 6): read-only exposure check with
       the mitigation commands printed for you to review.
   Real remediation = migrate the workload to 2019/2022/2025.


 SAFETY RULES BUILT INTO THE INSTALLER
 -------------------------------------
   - Installs only packages for the exact OS build detected; x64 only.
   - Checks SHA-256 + Microsoft signature of every file before installing.
   - Skips already-installed updates and superseded packages.
   - Never disables, stops or reconfigures IIS or ASP.NET.
   - Refuses to install if a restart is already pending (restart first).
   - "Remediated" is decided from the RUNNING OS build and the .NET file
     versions compared with Microsoft's fixed builds - not from the installer's
     exit code. Before the restart a CVE shows as PENDING-RESTART.


 FOLDERS
 -------
   START-HERE.cmd           menu
   Scripts\                 PowerShell (4.0+), manifest.json, packages.json
   Documentation\           KB_Inventory.csv, CVE_Mapping.csv, Installation_Guide.txt,
                            Checksums_SHA256.txt
   Windows_Server_20xx\     Windows_Updates (8 Dec LCU, superseded),
                            IIS (10 Dec OOB LCU), DotNet
   Windows_10\, Windows_11\ .NET packages
   Logs on the VM:          C:\ProgramData\OfflineSecurityToolbox\Logs


 EDITIONS
 --------
   Full ISO:        Windows_Offline_Security_Toolbox_2026.iso (every OS, about 12.6 GB)
   One ISO per OS:  Windows_Offline_Security_Toolbox_2026_<OS folder>.iso
                    Same scripts and docs, only that OS's packages (Scripts\media.json).
                    On another OS the installer stops with "WRONG ISO" and installs nothing.

 Sources: Microsoft Update Catalog; MSRC Security Update Guide (CVRF 2026-Dec).
==============================================================================
