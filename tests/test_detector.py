import unittest
from src.detector import Detector


class TestDetector(unittest.TestCase):
    def setUp(self):
        self.detector = Detector({
            "per_source_threshold": 30,
            "global_threshold": 80
        })

    def test_rule_a(self):
        alerts = self.detector.detect({
            "per_source_requests": 35,
            "total_requests": 50
        }, 10)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule"], "A")

    def test_rule_b(self):
        alerts = self.detector.detect({
            "per_source_requests": 10,
            "total_requests": 90
        }, 10)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule"], "B")

    def test_normal(self):
        alerts = self.detector.detect({
            "per_source_requests": 5,
            "total_requests": 20
        }, 10)

        self.assertEqual(alerts, [])


if __name__ == "__main__":
    unittest.main()