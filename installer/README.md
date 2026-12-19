# 403 WiX v4 MSI installer

Packages `403d.exe` (`403Service` as `LocalSystem`) and `403.exe` (Tauri v2 tray UI).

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

These tests check XML validity, required identifiers, SYSTEM DACL / SDDL markers, and script hygiene (no download cradles, no remote URLs). They do **not** produce an MSI.

## Windows 10/11 verification (required hardware)

On a clean Windows 10/11 machine with WiX v4, Rust, and Node already installed:

```powershell
.\installer\Build-403Installer.ps1
msiexec /i .\installer\out\403.msi
.\installer\Verify-403Install.ps1 -LaunchUi
```

Still needs Windows hardware:

- `wix build` and MSI install / uninstall
- SCM registration of `403Service` as `LocalSystem` with failure recovery
- Live NTFS DACL on `C:\ProgramData\403\Vault\`
- Live `\\.\pipe\403Ipc` SDDL and client connect
- `403.exe` launch, Start Menu shortcut, tray autostart
- WebView2 RAM budget: `< 80 MB` active, `< 15 MB` minimized to tray

The Linux VM cannot install a Windows service, apply NTFS DACLs, or host WebView2.
