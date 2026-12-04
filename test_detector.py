"""Offline regression checks for the detector, not a performance benchmark."""
import unittest
from unittest.mock import patch

import numpy as np
from detector import EnsembleDetector
import config
import simulator


class DetectorTests(unittest.TestCase):
    def test_ensemble_separates_seeded_fixture_windows(self):
        with patch.object(simulator, 'rng', np.random.default_rng(42)):
            detector = EnsembleDetector()
            detector.fit(simulator.normal(600))
            fixtures = {'normal': simulator.normal(40)}
            fixtures.update({kind: simulator.attack(40, kind) for kind in ('syn', 'udp', 'http')})

        for kind, windows in fixtures.items():
            with self.subTest(kind=kind):
                flagged = 0
                for window in windows:
                    alert, votes = detector.is_attack(window)
                    self.assertEqual(set(votes), {'iforest', 'ocsvm', 'lof'})
                    self.assertEqual(alert, sum(votes.values()) >= config.VOTES_NEEDED)
                    flagged += alert
                if kind == 'normal':
                    self.assertLess(flagged, 10)
                else:
                    self.assertGreater(flagged, 30)


if __name__ == '__main__':
    unittest.main()
