# 403 WiX v4 MSI installer

Packages `403d.exe` (`403Service` as `LocalSystem`), `403.exe` (Tauri v2 tray UI) and `403-ask.exe` (runs the optional chat model).

Canonical identifiers used by `403.wxs` and the verification scripts:

| Item | Value |
| --- | --- |
| Product | `403` |
| Service | `403Service` / `403d.exe` |
| Desktop | `403.exe` |
| Named pipe | `\\.\pipe\403Ipc` |
| Vault | `C:\ProgramData\403\Vault\` |
| Vault SDDL | `D:P(A;;FA;;;SY)` |
| Firewall prefix | `403-Block-<PID>` |

## Linux verification (this environment)

```bash
python3 installer/tests/test_installer.py
```

These tests check XML validity, required identifiers, SYSTEM DACL / SDDL markers, install-folder ACLs, MajorUpgrade / uninstall cleanup hooks, vault preservation, and script hygiene (no download cradles, no remote URLs). They do **not** produce an MSI.

`THIRD_PARTY_NOTICES.txt` holds the licenses of the libraries inside 403 and is installed next to it. After a dependency changes, write it again with `python installer/third_party_notices.py`. CI fails when it is out of date.

## Windows 10/11 verification (required hardware)

On a clean Windows 10/11 machine with WiX v4, Rust, and Node already installed:

```powershell
.\installer\Build-403Installer.ps1
msiexec /i .\installer\out\403.msi
.\installer\Verify-403Install.ps1 -LaunchUi
msiexec /x .\installer\out\403.msi
.\installer\Verify-403Uninstall.ps1
```

Upgrade (`msiexec /i` over an older 403 MSI) must keep `C:\ProgramData\403\Vault\`, models, and baseline data, and must not drop active `403-Block-<PID>` firewall rules. Full uninstall stops `403.exe`, removes `403-Block-*` rules, unregisters `403Service`, and leaves the SYSTEM-only vault in place.

Uninstall also leaves the optional chat model, which 403 keeps in `%LOCALAPPDATA%\403\chat`. Delete it on the Settings page first to free the 5 GB. API keys for the AI guard stay in Windows Credential Manager, under names that start with `403 AI guard/`. Delete them on the Your AI page or in Credential Manager.

Still needs Windows hardware:

- `wix build` and MSI install / upgrade / uninstall
- SCM registration of `403Service` as `LocalSystem` with failure recovery
- Live NTFS DACLs on the install folder, `C:\ProgramData\403\`, and `C:\ProgramData\403\Vault\`
- Live `\\.\pipe\403Ipc` SDDL and client connect
- `403.exe` launch, Start Menu shortcut, tray autostart
- Uninstall cleanup of `403-Block-*` firewall rules
- WebView2 RAM budget: `< 80 MB` active, `< 15 MB` minimized to tray

The Linux VM cannot install a Windows service, apply NTFS DACLs, or host WebView2.
