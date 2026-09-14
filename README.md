# HostnameForensics

![Version](https://img.shields.io/badge/version-0.1.2-blue) ![License](https://img.shields.io/badge/license-MIT-green) ![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11-0078D4)

<p align="center">
  <a href="https://ko-fi.com/X8K126YVER">
    <img height="42" src="https://storage.ko-fi.com/cdn/kofi2.png?v=3" alt="Buy me a coffee on Ko-fi" />
  </a>
</p>

<p align="center">
  <sub><em>If this project helps you, a coffee helps me keep working on it.</em></sub>
</p>

Find **how, when, and by what/whom** a Windows PC's hostname was changed — and collect the raw logs into a single zip for offline review.

## What it checks

| # | Evidence source | What it proves |
|---|-----------------|----------------|
| 1 | Live vs. registry names (`ComputerName` / `ActiveComputerName`) | Current identity + **pending un-rebooted rename** |
| 2 | Registry key last-write times (`RegQueryInfoKey`) | Approximate moment the rename command executed |
| 3 | System event **6011** (NetBT) | The smoking gun: `old name -> new name` with exact timestamp |
| 4 | System **1074** | Who/what initiated the reboot that applied the rename |
| 5 | Security **4781 / 4688 / 4624** | Domain account rename, the renaming process (Settings app, sysdm.cpl, netdom, wmic, PowerShell), and who was logged on |
| 6 | MDM / Provisioning event channels | Rename pushed by Intune (Accounts CSP) or a provisioning package |
| 7 | `C:\Windows\debug\NetSetup.LOG` | Rename/domain-join API calls (`NetpChangeMachineName`, …) |
| 8 | `C:\Windows\Panther` unattend/sysprep files | Name set by an imaging answer file during OOBE |

Everything is correlated into a unified timeline plus a plain-English **assessment** of how the rename most likely happened.

## Evidence collection

Each run also exports the raw material (System / Application / Security / MDM / Provisioning `.evtx`, `NetSetup.LOG`, Panther files, `.reg` exports of the name keys) into `Evidence\` and zips the entire run folder — **copy that one zip** to another machine for independent review.

## Usage

```powershell
# Run from an ELEVATED PowerShell prompt for full results:
powershell -ExecutionPolicy Bypass -File .\Invoke-HostnameForensics.ps1

# Options:
.\Invoke-HostnameForensics.ps1 -DaysBack 365            # narrower search window (default 730)
.\Invoke-HostnameForensics.ps1 -OutputDir C:\Temp\hf    # choose output location
.\Invoke-HostnameForensics.ps1 -NoZip                   # skip the evidence zip
```

Output goes to the **Desktop** by default (`HostnameForensics_<PC>_<timestamp>\` + the zip right beside it) — safe even for elevated right-click runs that start in System32. Contents: console report + `HostnameForensics-Report.txt` / `.json` / `.html` (dark theme) + `Evidence\`.

## Notes

- **Read-only** — makes no changes to the system beyond writing its own output folder.
- Works in Windows PowerShell 5.1 (stock Windows 11) and PowerShell 7.x.
- Runs without admin, but elevation unlocks the Security log (who/what process), `NetSetup.LOG`, and the Security `.evtx` export. Non-elevated runs say exactly what was skipped.
- Renames only take effect at reboot: if `ComputerName` ≠ `ActiveComputerName`, the script flags a **staged rename** that hasn't applied yet.

## License

MIT

