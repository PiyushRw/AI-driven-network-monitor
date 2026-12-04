import unittest
from unittest.mock import patch

import config
from detector import EnsembleDetector


class DemoTests(unittest.TestCase):
    def test_synthetic_demo_never_loads_or_writes_live_state(self):
        with (patch('socket.socket', side_effect=AssertionError('no sockets in offline demo')),
              patch('psutil.net_io_counters', side_effect=AssertionError('no live sampling')),
              patch('psutil.net_connections', side_effect=AssertionError('no connection inspection')),
              patch('sqlite3.connect', side_effect=AssertionError('no live database')),
              patch('mitigation.block', side_effect=AssertionError('no mitigation')),
              patch('subprocess.run', side_effect=AssertionError('no system actions')),
              patch.object(EnsembleDetector, 'load', side_effect=AssertionError('no live model load')),
              patch.object(EnsembleDetector, 'save', side_effect=AssertionError('no live model save'))):
            from demo import SyntheticDemo

            demo = SyntheticDemo()
            self.assertEqual(len(demo.tick()['x']), len(config.FEATURES))
            for kind in ('syn', 'udp'):
                demo.set_scenario(kind)
                for _ in range(config.CONSECUTIVE_WINDOWS - 1):
                    self.assertFalse(demo.tick()['attack'])
                self.assertTrue(demo.tick()['attack'])
            demo.set_scenario(None)
            self.assertFalse(demo.tick()['attack'])

    def test_live_engine_has_no_synthetic_entry_points(self):
        from engine import Engine

        self.assertFalse(hasattr(Engine, 'train_synthetic'))
        self.assertEqual(config.MODEL_PATH, 'live_model.joblib')
