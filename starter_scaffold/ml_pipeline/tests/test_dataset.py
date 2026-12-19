"""Mordor-format JSONL ingestion tests."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

PIPELINE_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PIPELINE_DIR))

from dataset import load_jsonl_dataset, mordor_record_to_window
from features import extract_features

SAMPLE = PIPELINE_DIR / "testdata" / "mordor_sample.jsonl"


class DatasetIngestTests(unittest.TestCase):
    def test_mordor_jsonl_extracts_labeled_rows(self) -> None:
        matrix, labels = load_jsonl_dataset([SAMPLE])
        self.assertEqual(matrix.shape, (2, 20))
        self.assertEqual(list(labels), [0, 1])

    def test_encoded_powershell_mordor_row_sets_lolbin_and_encoded_flags(self) -> None:
        record = {
            "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "CommandLine": "powershell.exe -NoP -W Hidden -Enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=",
            "ParentImage": r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
            "IntegrityLevel": "Medium",
            "is_signed": True,
            "signer_name": "Microsoft Windows",
        }
        features = extract_features(mordor_record_to_window(record))
        self.assertEqual(features[4], 1.0)  # parent office
        self.assertEqual(features[5], 1.0)  # lolbin
        self.assertEqual(features[8], 1.0)  # encoded
        self.assertEqual(features[9], 1.0)  # hidden


if __name__ == "__main__":
    unittest.main()
