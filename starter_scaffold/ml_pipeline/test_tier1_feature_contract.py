"""Dependency-free checks for the v1 model ABI and Python training adapter."""

import ast
import json
from pathlib import Path
import tempfile
import unittest

from tier1_feature_contract import FEATURE_INDEX, NUM_FEATURES, SCHEMA_PATH, read_feature_index


V1_COLUMNS = (
    "is_signed",
    "is_microsoft_signed",
    "is_running_from_temp_or_appdata",
    "is_running_from_system32",
    "parent_is_office_or_browser",
    "child_is_lolbin",
    "cmdline_length",
    "cmdline_shannon_entropy",
    "has_encoded_command_flag",
    "has_hidden_window_flag",
    "has_url_in_cmdline",
    "lineage_depth",
    "seen_in_7day_baseline",
    "child_spawn_rate_60s",
    "files_modified_60s",
    "files_renamed_60s",
    "avg_written_file_entropy",
    "unique_external_ips_60s",
    "domain_seen_in_baseline",
    "integrity_level_numeric",
)


class FeatureContractTest(unittest.TestCase):
    def test_model_abi(self):
        self.assertEqual(NUM_FEATURES, 20)
        self.assertEqual(tuple(FEATURE_INDEX.items()), tuple(zip(V1_COLUMNS, range(20))))

    def test_invalid_schema(self):
        for case in ("wrong width", "duplicate name", "duplicate index", "non-integer index"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as directory:
                schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
                rows = schema["x-feature-index-map"]
                if case == "wrong width":
                    schema["properties"]["features"]["maxItems"] = 21
                elif case == "duplicate name":
                    rows[1]["name"] = rows[0]["name"]
                elif case == "duplicate index":
                    rows[1]["index"] = rows[0]["index"]
                else:
                    rows[1]["index"] = True
                bad = Path(directory) / "shape.json"
                bad.write_text(json.dumps(schema), encoding="utf-8")
                with self.assertRaises(ValueError):
                    read_feature_index(bad)

    def test_synthetic_data_assigns_each_named_column_once(self):
        source = Path(__file__).with_name("train_tier1_onnx.py").read_text(encoding="utf-8")
        nodes = tuple(ast.walk(ast.parse(source)))
        for matrix in ("X_benign", "X_mal"):
            keys = []
            for node in nodes:
                if not isinstance(node, ast.Subscript) or not isinstance(node.ctx, ast.Store):
                    continue
                if not isinstance(node.value, ast.Name) or node.value.id != matrix:
                    continue
                column = node.slice.elts[1]
                self.assertIsInstance(column, ast.Subscript)
                self.assertEqual(column.value.id, "FEATURE_INDEX")
                keys.append(column.slice.value)
            self.assertCountEqual(keys, V1_COLUMNS)


if __name__ == "__main__":
    unittest.main()
