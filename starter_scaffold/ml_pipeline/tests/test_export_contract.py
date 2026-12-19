"""Deployment-score and export contract checks using numeric fixtures only."""

from pathlib import Path
from types import SimpleNamespace
import sys
import unittest
from unittest.mock import patch

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import train_tier1_onnx as trainer


class Session:
    def __init__(self, probabilities):
        self.probabilities = probabilities

    def get_inputs(self):
        return [SimpleNamespace(name="float_input")]

    def run(self, names, feed):
        if names != ["probabilities"] or feed["float_input"].dtype != np.float32:
            raise ValueError("wrong ONNX read contract")
        return [self.probabilities]


class ExportTests(unittest.TestCase):
    def test_reads_positive_probability_only(self):
        matrix = np.zeros((2, 20))
        session = Session(np.asarray([[0.8, 0.2], [0.3, 0.7]], dtype=np.float32))
        np.testing.assert_allclose(trainer._lgbm_positive_proba(session, matrix), [0.2, 0.7])

    def test_rejects_wrong_shape_or_invalid_probabilities(self):
        matrix = np.zeros((1, 20))
        for output in ([[0.5]], [[np.nan, 0.5]], [[-0.1, 1.1]], [[0, 1]]):
            with self.subTest(output=output), self.assertRaises(RuntimeError):
                trainer._lgbm_positive_proba(Session(output), matrix)

    def test_export_drift_is_not_reported_as_parity(self):
        trainer.verify_classifier_export(np.array([0.2, 0.8]), np.array([0.2, 0.8]))
        with self.assertRaises(AssertionError):
            trainer.verify_classifier_export(np.array([0.2]), np.array([0.3]))
        with self.assertRaisesRegex(AssertionError, "changed the Tier 1 alert decision"):
            trainer.verify_classifier_export(np.array([0.6499999]), np.array([0.6500001]))

    def test_bootstrap_does_not_read_contract_fixtures(self):
        rows = np.zeros((2, 20))
        labels = np.array([0, 1])
        with (
            patch.object(trainer, "synthesize_labeled_windows", return_value=([], labels)),
            patch.object(trainer, "windows_to_matrix", return_value=rows),
            patch.object(trainer, "FIXTURE_PATH") as fixtures,
        ):
            matrix, result_labels = trainer.generate_synthetic_bootstrap_data(n_samples=2)
            self.assertIs(matrix, rows)
            self.assertIs(result_labels, labels)
            self.assertEqual(fixtures.mock_calls, [])


if __name__ == "__main__":
    unittest.main()
