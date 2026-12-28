#!/usr/bin/env python3
"""Cross-platform checks for the 403 WiX manifest and installer scripts."""

from __future__ import annotations

import re
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WXS = ROOT / "403.wxs"
BUILD = ROOT / "Build-403Installer.ps1"
VERIFY = ROOT / "Verify-403Install.ps1"
VERIFY_UNINSTALL = ROOT / "Verify-403Uninstall.ps1"
CLEANUP = ROOT / "Invoke-403UninstallCleanup.ps1"
README = ROOT / "README.md"

WIX_NS = {
    "w": "http://wixtoolset.org/schemas/v4/wxs",
    "util": "http://wixtoolset.org/schemas/v4/wxs/util",
}
IDENTIFIERS = [
    "403Service",
    "403d.exe",
    "403.exe",
    r"\\.\pipe\403Ipc",
    r"C:\ProgramData\403\Vault",
    "403-Block-",
    "LocalSystem",
]
REMOTE = re.compile(r"https?://", re.IGNORECASE)
DOWNLOAD = re.compile(
    r"Invoke-WebRequest|Invoke-RestMethod|DownloadString|Start-BitsTransfer|Net\.WebClient",
    re.IGNORECASE,
)
SCRIPT_PATHS = (BUILD, VERIFY, VERIFY_UNINSTALL, CLEANUP, README)


def _component(root: ET.Element, component_id: str) -> ET.Element:
    for component in root.findall(".//w:Component", WIX_NS):
        if component.attrib.get("Id") == component_id:
            return component
    raise AssertionError(f"missing Component Id={component_id}")


def _permission_users(component: ET.Element) -> set[str]:
    users: set[str] = set()
    for node in component.findall(".//util:PermissionEx", WIX_NS):
        user = node.attrib.get("User")
        if user:
            users.add(user)
    return users


class InstallerManifestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tree = ET.parse(WXS)
        cls.root = cls.tree.getroot()
        cls.text = WXS.read_text(encoding="utf-8")

    def test_xml_is_well_formed_wix_v4(self) -> None:
        self.assertTrue(self.root.tag.endswith("Wix"))
        self.assertIn("http://wixtoolset.org/schemas/v4/wxs", self.root.tag)
        package = self.root.find("w:Package", WIX_NS)
        self.assertIsNotNone(package)
        assert package is not None
        self.assertEqual(package.attrib.get("Name"), "403")
        self.assertEqual(package.attrib.get("Manufacturer"), "Kshot")
        self.assertEqual(package.attrib.get("Scope"), "perMachine")

    def test_canonical_identifiers_present(self) -> None:
        for ident in IDENTIFIERS:
            self.assertIn(ident, self.text, ident)
        self.assertIn("403Service", self.text)
        self.assertRegex(self.text, r'Name="403Service"')
        self.assertRegex(self.text, r'Account="LocalSystem"')
        self.assertRegex(self.text, r'Start="auto"')

    def test_service_failure_recovery_present(self) -> None:
        self.assertIn('FirstFailureActionType="restart"', self.text)
        self.assertIn("util:ServiceConfig", self.text)
        self.assertIn('Stop="both"', self.text)
        self.assertIn('Remove="uninstall"', self.text)

    def test_vault_system_only_dacl_markers(self) -> None:
        self.assertIn(r"C:\ProgramData\403\Vault", self.text)
        self.assertIn("D:P(A;;FA;;;SY)", self.text)
        self.assertIn('Name="Vault"', self.text)
        vault = _component(self.root, "VaultFolder")
        self.assertEqual(_permission_users(vault), {"SYSTEM"})
        permission = vault.find(".//util:PermissionEx", WIX_NS)
        self.assertIsNotNone(permission)
        assert permission is not None
        self.assertEqual(permission.attrib.get("GenericAll"), "yes")
        self.assertNotIn("Users", _permission_users(vault))
        self.assertNotIn("Everyone", self.text)

    def test_install_and_programdata_dacls_deny_user_write(self) -> None:
        install = _component(self.root, "InstallFolderAcl")
        self.assertEqual(
            _permission_users(install),
            {"SYSTEM", "Administrators", "Users"},
        )
        users_ace = [
            node
            for node in install.findall(".//util:PermissionEx", WIX_NS)
            if node.attrib.get("User") == "Users"
        ]
        self.assertEqual(len(users_ace), 1)
        self.assertEqual(users_ace[0].attrib.get("GenericRead"), "yes")
        self.assertEqual(users_ace[0].attrib.get("GenericExecute"), "yes")
        self.assertNotEqual(users_ace[0].attrib.get("GenericAll"), "yes")
        self.assertNotEqual(users_ace[0].attrib.get("GenericWrite"), "yes")

        for component_id in ("DataRootDir", "ModelsFolder", "AppDataFolder"):
            component = _component(self.root, component_id)
            permission = component.find("w:CreateFolder/w:PermissionEx", WIX_NS)
            self.assertIsNotNone(permission, component_id)
            assert permission is not None
            # Protected, so the write access ProgramData grants Users is not
            # inherited. Users only get read and execute (0x1200a9).
            self.assertEqual(
                permission.attrib.get("Sddl"),
                "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)",
                component_id,
            )

    def test_upgrade_preserves_programdata_and_blocks_downgrade(self) -> None:
        upgrade = self.root.find("w:Package/w:MajorUpgrade", WIX_NS)
        self.assertIsNotNone(upgrade)
        assert upgrade is not None
        self.assertEqual(upgrade.attrib.get("AllowSameVersionUpgrades"), "no")
        self.assertEqual(upgrade.attrib.get("Schedule"), "afterInstallInitialize")
        self.assertIn("A newer version of 403 is already installed.", self.text)
        for component_id in (
            "DataRootDir",
            "VaultFolder",
            "ModelsFolder",
            "AppDataFolder",
        ):
            component = _component(self.root, component_id)
            self.assertEqual(component.attrib.get("Permanent"), "yes", component_id)
            self.assertEqual(component.attrib.get("NeverOverwrite"), "yes", component_id)

    def test_uninstall_closes_ui_and_cleans_managed_firewall_rules(self) -> None:
        close = self.root.find("w:Package/util:CloseApplication", WIX_NS)
        self.assertIsNotNone(close)
        assert close is not None
        self.assertEqual(close.attrib.get("Target"), "403.exe")

        action = None
        for candidate in self.root.findall("w:Package/w:CustomAction", WIX_NS):
            if candidate.attrib.get("Id") == "UninstallCleanup":
                action = candidate
                break
        self.assertIsNotNone(action)
        assert action is not None
        self.assertIn("Invoke-403UninstallCleanup.ps1", action.attrib.get("ExeCommand", ""))
        self.assertIn("powershell.exe", action.attrib.get("ExeCommand", ""))

        scheduled = None
        for candidate in self.root.findall(
            "w:Package/w:InstallExecuteSequence/w:Custom", WIX_NS
        ):
            if candidate.attrib.get("Action") == "UninstallCleanup":
                scheduled = candidate
                break
        self.assertIsNotNone(scheduled)
        assert scheduled is not None
        condition = scheduled.attrib.get("Condition", "")
        self.assertIn('REMOVE="ALL"', condition)
        self.assertIn("NOT UPGRADINGPRODUCTCODE", condition)
        self.assertEqual(scheduled.attrib.get("Before"), "StopServices")

        cleanup_component = _component(self.root, "UninstallCleanupScript")
        files = [
            node.attrib.get("Source")
            for node in cleanup_component.findall("w:File", WIX_NS)
        ]
        self.assertIn("Invoke-403UninstallCleanup.ps1", files)

    def test_ui_shortcut_and_tray_autostart(self) -> None:
        self.assertIn("Start Menu", self.text.replace("StartMenu", "Start Menu"))
        self.assertIn("CurrentVersion\\Run", self.text)
        self.assertIn("403.exe", self.text)
        self.assertIn("--tray", self.text)
        shortcut = _component(self.root, "StartMenuShortcut")
        keypath = shortcut.find("w:RegistryValue", WIX_NS)
        self.assertIsNotNone(keypath)
        assert keypath is not None
        self.assertEqual(keypath.attrib.get("Root"), "HKLM")

    def test_models_and_data_directories(self) -> None:
        self.assertIn('Name="models"', self.text)
        self.assertIn('Name="data"', self.text)


class InstallerScriptTests(unittest.TestCase):
    def test_scripts_exist_and_stay_offline(self) -> None:
        for path in SCRIPT_PATHS:
            self.assertTrue(path.is_file(), path)
            text = path.read_text(encoding="utf-8")
            self.assertIsNone(REMOTE.search(text), f"remote URL in {path.name}")
            self.assertIsNone(DOWNLOAD.search(text), f"download cradle in {path.name}")
            self.assertNotIn("Kyle", text)

    def test_verify_script_covers_required_checks(self) -> None:
        text = VERIFY.read_text(encoding="utf-8")
        for needle in (
            "403Service",
            "403d.exe",
            r"C:\ProgramData\403\Vault",
            "403Ipc",
            "403.exe",
            "LocalSystem",
            "qfailure",
            "Invoke-403UninstallCleanup.ps1",
            r"C:\ProgramData\403\models",
        ):
            self.assertIn(needle, text)

    def test_uninstall_verifier_preserves_vault_and_requires_rule_cleanup(self) -> None:
        text = VERIFY_UNINSTALL.read_text(encoding="utf-8")
        for needle in (
            "403Service",
            "403d.exe",
            "403.exe",
            "403-Block-",
            r"C:\ProgramData\403\Vault",
            "SYSTEM-only",
        ):
            self.assertIn(needle, text)
        self.assertIn("must preserve quarantine evidence", text)

    def test_cleanup_script_only_touches_managed_firewall_prefix(self) -> None:
        text = CLEANUP.read_text(encoding="utf-8")
        self.assertIn("403-Block-", text)
        self.assertIn("Get-NetFirewallRule", text)
        self.assertIn("Remove-NetFirewallRule", text)
        self.assertIn("StartsWith($FirewallPrefix", text)
        self.assertIn(r"C:\ProgramData\403\Vault", text)
        self.assertIn("Preserved vault directory", text)
        self.assertNotIn("Remove-Item", text)
        self.assertNotIn("rd /s", text.lower())
        # Guard the closed prefix helper with representative names.
        self.assertTrue(_managed_rule("403-Block-4242"))
        self.assertTrue(_managed_rule("403-Block-4242-203.0.113.50"))
        self.assertFalse(_managed_rule("Windows-Default"))
        self.assertFalse(_managed_rule("403-block-4242"))
        self.assertFalse(_managed_rule(" 403-Block-4242"))
        self.assertFalse(_managed_rule("Core Networking"))

    def test_build_script_invokes_wix_locally(self) -> None:
        text = BUILD.read_text(encoding="utf-8")
        self.assertIn("wix build", text)
        self.assertIn("403d.exe", text)
        self.assertIn("403.exe", text)
        self.assertIn("--offline", text)
        self.assertIn("WixToolset.Util.wixext", text)

    def test_readme_separates_linux_and_windows_evidence(self) -> None:
        text = README.read_text(encoding="utf-8")
        self.assertIn("Linux verification", text)
        self.assertIn("Windows 10/11", text)
        self.assertIn("80 MB", text)
        self.assertIn("15 MB", text)
        self.assertIn("Verify-403Uninstall.ps1", text)
        self.assertIn("403-Block-", text)


def _managed_rule(name: str) -> bool:
    prefix = "403-Block-"
    return bool(name) and name == name.strip() and name.startswith(prefix)


if __name__ == "__main__":
    unittest.main()
