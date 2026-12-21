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

    def test_matches_rust_probability_contract_and_threshold(self):
        for dtype, row in [(np.float64, [0.4, 0.6]), (np.float32, [0.6, 0.6])]:
            with self.assertRaises(RuntimeError):
                trainer._lgbm_positive_proba(Session(np.array([row], dtype=dtype)), np.zeros((1, 20)))
        threshold = np.float32(0.65)
        previous = np.nextafter(threshold, np.float32(0))
        np.testing.assert_array_equal(
            trainer.service_alerts([float(previous), float(threshold)]), [False, True]
        )
        trainer.verify_classifier_export(np.array([0.65]), np.array([float(threshold)]))

    def test_dynamic_batch_metadata_matches_actual_outputs(self):
        import lightgbm as lgb
        import onnxruntime as ort
        import tempfile

        ort.disable_telemetry_events()
        x = np.zeros((64, trainer.NUM_FEATURES), dtype=np.float32)
        x[32:, 0] = 1.0
        model = lgb.LGBMClassifier(n_estimators=3, n_jobs=1, verbosity=-1)
        model.fit(x, x[:, 0].astype(int))
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "synthetic.onnx"
            trainer.export_lightgbm(model, path)
            options = ort.SessionOptions()
            options.intra_op_num_threads = 1
            session = ort.InferenceSession(path.read_bytes(), options, providers=["CPUExecutionProvider"])
            self.assertEqual(session.get_inputs()[0].shape, ["batch", trainer.NUM_FEATURES])
            self.assertEqual({out.name: out.shape for out in session.get_outputs()},
                             {"label": ["batch"], "probabilities": ["batch", 2]})
            for size in (1, 41, 64):
                labels, probabilities = session.run(
                    ["label", "probabilities"], {"float_input": x[:size]}
                )
                self.assertEqual(labels.shape, (size,))
                self.assertEqual(probabilities.shape, (size, 2))
                np.testing.assert_array_equal(labels, probabilities.argmax(axis=1))
                trainer.verify_classifier_export(
                    model.predict_proba(x[:size])[:, 1],
                    trainer._lgbm_positive_proba(session, x[:size]),
                )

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
