"""Exercise the offline evaluator with local fixture files, not real benchmark data."""
from contextlib import chdir, redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import numpy as np
import pandas as pd

from flow_eval import evaluate_cicids as evaluation


class FlowEvaluationTests(unittest.TestCase):
    def test_csv_pipeline_emits_predictions_scores_and_model(self):
        rng = np.random.default_rng(7)

        def rows(n, label, mean):
            frame = pd.DataFrame(rng.lognormal(mean, 0.3, size=(n, len(evaluation.BASE))),
                                 columns=[' ' + c for c in evaluation.BASE])
            return frame.assign(**{' Label': label})

        with TemporaryDirectory() as directory, chdir(directory):
            rows(90, ' BENIGN ', 3).to_csv('train.csv', index=False)
            pd.concat([rows(30, 'BENIGN', 3), rows(30, 'DDoS', 6)]).to_csv('test.csv', index=False)
            out = StringIO()
            with (patch('sys.argv', ['evaluate_cicids.py', '--train', 'train.csv', '--test', 'test.csv', '--baseline']),
                  patch('socket.socket', side_effect=AssertionError('no network in evaluation')),
                  redirect_stdout(out)):
                evaluation.main()

            summary = pd.read_csv('results.csv')
            predictions = pd.read_csv('predictions.csv')
            self.assertEqual(len(summary), 5)
            self.assertIn('stratified random split', summary.iloc[-1]['model'])
            self.assertIn('not the live window detector', out.getvalue())
            self.assertEqual(predictions['is_attack_truth'].value_counts().to_dict(), {0: 30, 1: 30})
            self.assertTrue(np.isfinite(predictions['ensemble_score']).all())
            self.assertGreater(Path('flow_detector.joblib').stat().st_size, 0)
