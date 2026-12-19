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
README = ROOT / "README.md"

WIX_NS = {"w": "http://wixtoolset.org/schemas/v4/wxs"}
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

    def test_canonical_identifiers_present(self) -> None:
        for ident in IDENTIFIERS:
            self.assertIn(ident, self.text, ident)
        self.assertIn("403Service", self.text)
        self.assertRegex(self.text, r'Name="403Service"')
        self.assertRegex(self.text, r'Account="LocalSystem"')
        self.assertRegex(self.text, r'Start="auto"')

    def test_service_failure_recovery_present(self) -> None:
        self.assertIn("FirstFailureActionType=\"restart\"", self.text)
        self.assertIn("util:ServiceConfig", self.text)

    def test_vault_system_only_dacl_markers(self) -> None:
        self.assertIn(r"C:\ProgramData\403\Vault", self.text)
        self.assertIn("D:P(A;;FA;;;SY)", self.text)
        self.assertIn('User="SYSTEM"', self.text)
        self.assertIn("GenericAll=\"yes\"", self.text)
        self.assertIn('Name="Vault"', self.text)

    def test_ui_shortcut_and_tray_autostart(self) -> None:
        self.assertIn("Start Menu", self.text.replace("StartMenu", "Start Menu"))
        self.assertIn("CurrentVersion\\Run", self.text)
        self.assertIn("403.exe", self.text)
        self.assertIn("--tray", self.text)

    def test_models_and_data_directories(self) -> None:
        self.assertIn('Name="models"', self.text)
        self.assertIn('Name="data"', self.text)


class InstallerScriptTests(unittest.TestCase):
    def test_scripts_exist_and_stay_offline(self) -> None:
        for path in (BUILD, VERIFY, README):
            self.assertTrue(path.is_file(), path)
            text = path.read_text(encoding="utf-8")
            self.assertIsNone(REMOTE.search(text), f"remote URL in {path.name}")
            self.assertIsNone(DOWNLOAD.search(text), f"download cradle in {path.name}")
            self.assertNotIn("Kyle", text)

    def test_verify_script_covers_required_checks(self) -> None:
        text = VERIFY.read_text(encoding="utf-8")
        for needle in (
            "403Service",
            r"C:\ProgramData\403\Vault",
            "403Ipc",
            "403.exe",
            "LocalSystem",
        ):
            self.assertIn(needle, text)

    def test_build_script_invokes_wix_locally(self) -> None:
        text = BUILD.read_text(encoding="utf-8")
        self.assertIn("wix build", text)
        self.assertIn("403d.exe", text)
        self.assertIn("403.exe", text)
        self.assertIn("--offline", text)

    def test_readme_separates_linux_and_windows_evidence(self) -> None:
        text = README.read_text(encoding="utf-8")
        self.assertIn("Linux verification", text)
        self.assertIn("Windows 10/11", text)
        self.assertIn("80 MB", text)
        self.assertIn("15 MB", text)


if __name__ == "__main__":
    unittest.main()
