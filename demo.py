"""Offline synthetic dashboard state. No collector, persistence, or actions."""
import config
from detector import EnsembleDetector
import simulator


class SyntheticDemo:
    def __init__(self):
        self.detector = EnsembleDetector()
        self.detector.fit(simulator.normal(600))
        self.set_scenario(None)

    def set_scenario(self, kind):
        self.scenario = kind
        self.streak = 0

    def tick(self):
        x = (simulator.normal(1) if self.scenario is None else simulator.attack(1, self.scenario))[0]
        anomalous, votes = self.detector.is_attack(x)
        self.streak = self.streak + 1 if anomalous else 0
        return {"x": x, "votes": votes, "attack": self.streak >= config.CONSECUTIVE_WINDOWS,
                "msg": f"Synthetic {self.scenario or 'normal'} samples"}
