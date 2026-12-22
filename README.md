# Windows Offline Security Toolbox 2026

Offline patch media for Windows VMs (VMware ESXi or any hypervisor) without internet access, for the December 2026 vulnerabilities:

| CVE | Name | Component |
|---|---|---|
| CVE-2026-142748 | "NemesIIS" | .NET Framework / ASP.NET (RCE) |
| CVE-2026-105519 | | IIS (RCE) |
| CVE-2026-145705 | "IIS2Bleed" | HTTP.sys |

Covered: Windows Server 2016, 2019, 2022, 2025, Windows 10 and 11 (.NET packages). Server 2012 / 2012 R2: no Microsoft fix exists, so the media carries a mitigation guide only.

## Download the ISOs

Get them from the **[Releases](../../releases)** page: one ISO per OS.
ISOs larger than 2 GB (Server 2016, 2019, 2025) are split into `.partNN` files:

1. Download all parts of the ISO you need, plus `JOIN-ISOs.cmd` and `SHA256SUMS.txt`, into one folder.
2. Run `JOIN-ISOs.cmd`. It rebuilds each ISO from its parts with `copy /b` and checks its SHA-256 with `certutil` (both built into Windows).
3. Use the ISO only if the script prints `SHA-256 OK`.

## Use on a server

1. Snapshot the VM. Attach the ISO matching the OS (vSphere: CD/DVD > Datastore ISO File).
2. Run `START-HERE.cmd` as administrator: detection, dry run, install, verification report.
3. Restart **from the console, vCenter or with `-Restart`**. Do not run `Restart-Computer` inside a remote PowerShell session: Windows can roll the update back at boot (seen on Server 2019).
4. The report (`C:\ProgramData\OfflineSecurityToolbox\Reports`) shows REMEDIATED / NOT-REMEDIATED per CVE, based on the running OS build and .NET file versions, never on the installer's exit code alone.

See `Toolbox/README.txt` and `Toolbox/Documentation/Installation_Guide.txt`.

## Rebuild the media yourself

The packages are downloaded directly from the Microsoft Update Catalog, then checked (catalog digest + Microsoft Authenticode signature + SHA-256). Only built-in Windows tools are needed (PowerShell 5.1, BITS, IMAPI2).

```powershell
Get-ChildItem -Recurse | Unblock-File
powershell -ExecutionPolicy Bypass -File .\Build-Toolbox.ps1          # full multi-OS ISO
powershell -ExecutionPolicy Bypass -File .\Build-PerOSIso.ps1         # one ISO per OS
```

## Testing

Tested end to end in offline Hyper-V VMs (`TestLab/`), Server Core evaluation editions starting from unpatched builds:

| OS | Result |
|---|---|
| Server 2016 (14393.693 → .9784) | Phase A 23/23, Phase B 9/9 |
| Server 2019 (17763.3650 → .9625) | Phase A 23/23, Phase B 9/9, rollback test 5/5 |
| Server 2022 (20348.587 → .6019) | Phase A 23/23, Phase B 9/9 |
| Server 2025 (26100.1742 → .34034) | Phase A 23/23, Phase B 9/9 |

Phase A: detection, dry run, install, automatic post-restart verification, idempotency, IIS untouched. Phase B: tampered package refused, pending restart refused, IIS + Forms auth exposure detected, install over remote PowerShell (DISM path).

**Not tested:** Windows 10/11 clients, Desktop Experience editions, real VMware ESXi. This is lab-tested, not production-certified: test on one non-critical VM with a snapshot first.
