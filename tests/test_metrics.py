import unittest
from src.metrics import RollingMetrics


class TestRollingMetrics(unittest.TestCase):
    def test_window(self):
        metrics = RollingMetrics(10)

        for timestamp in [0, 5, 10, 15]:
            metrics.add_event({
                "timestamp": timestamp,
                "client_id": "client-1",
                "status_code": 200,
                "decision": "allowed"
            })

        result = metrics.get_metrics("client-1")

        self.assertEqual(result["total_requests"], 2)
        self.assertEqual(result["per_source_requests"], 2)
        self.assertEqual(result["aggregate_rate"], 0.2)


if __name__ == "__main__":
    unittest.main()