"""Parity tests for the Python 20-feature extractor."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

PIPELINE_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(PIPELINE_DIR))

from features import FEATURE_NAMES, NUM_FEATURES, extract_features, shannon_entropy_bytes

FIXTURE_PATH = REPO_ROOT / "schemas" / "tier1_feature_fixtures.json"
SCHEMA_PATH = REPO_ROOT / "schemas" / "tier1_feature_vector.schema.json"


class FeatureExtractorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.fixtures = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
        cls.schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        cls.epsilon = float(cls.fixtures.get("epsilon", 1e-5))

    def test_schema_index_map_matches_extractor_names(self) -> None:
        index_map = self.schema["x-feature-index-map"]
        self.assertEqual(len(index_map), NUM_FEATURES)
        for entry in index_map:
            self.assertEqual(FEATURE_NAMES[entry["index"]], entry["name"])

    def test_fixture_file_has_required_attack_and_benign_cases(self) -> None:
        ids = {case["id"] for case in self.fixtures["cases"]}
        for required in (
            "benign_notepad_system32",
            "malicious_ransomware_burst",
            "malicious_encoded_powershell",
            "malicious_lolbin_office_spawn",
            "malicious_unsigned_temp_beacon",
        ):
            self.assertIn(required, ids)

    def test_extractor_matches_canonical_fixtures(self) -> None:
        self.assertEqual(self.fixtures["feature_count"], NUM_FEATURES)
        for case in self.fixtures["cases"]:
            actual = extract_features(case["window"])
            expected = case["expected_features"]
            self.assertEqual(len(actual), NUM_FEATURES, case["id"])
            self.assertEqual(len(expected), NUM_FEATURES, case["id"])
            for index, (got, want) in enumerate(zip(actual, expected)):
                self.assertAlmostEqual(
                    got,
                    want,
                    delta=self.epsilon,
                    msg=f"{case['id']} feature[{index}] {FEATURE_NAMES[index]}",
                )

    def test_shannon_entropy_bounds(self) -> None:
        self.assertEqual(shannon_entropy_bytes(b""), 0.0)
        self.assertEqual(shannon_entropy_bytes(b"AAAA"), 0.0)
        uniform = bytes(range(256))
        self.assertAlmostEqual(shannon_entropy_bytes(uniform), 8.0, places=5)

    def test_cmdline_length_clips_at_4096(self) -> None:
        window = {
            "process": {
                "image_name": "cmd.exe",
                "image_path": r"C:\Windows\System32\cmd.exe",
                "command_line": "A" * 5000,
                "is_signed": True,
                "signer_name": "Microsoft Windows",
                "integrity_level": "medium",
                "lineage": ["cmd.exe"],
            }
        }
        features = extract_features(window)
        self.assertEqual(features[6], 4096.0)


if __name__ == "__main__":
    unittest.main()
