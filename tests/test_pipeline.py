import json
import unittest
from io import StringIO
from pathlib import Path

from src.evaluate import summarize
from src.generate_traffic import generate
from src.process_events import process, read_events


class TestPipeline(unittest.TestCase):
    def setUp(self):
        self.config = json.loads(Path("config/settings.json").read_text())
        self.config.update(per_source_threshold=1, rate_limit_per_second=1)

    def run_events(self, times, client="one", label="legitimate"):
        data = StringIO()
        for time in times:
            print(json.dumps({
                "timestamp": time, "client_id": client, "method": "GET",
                "path": "/missing", "label": label
            }), file=data)
        data.seek(0)
        return list(process(read_events(data), self.config))

    def test_repeated_violation_and_expiry(self):
        rows = self.run_events([0, 0, 0, 0.1, 5, 5, 34.99, 35])
        self.assertEqual([r["status_code"] for r in rows],
                         [404, 404, 429, 429, 404, 403, 403, 404])
        self.assertEqual(rows[3]["violations"], 1)
        self.assertEqual(rows[5]["blocked_until"], 35)
        self.assertEqual(rows[-1]["violations"], 0)
        self.assertEqual(rows[-1]["state"], "suspicious")
        self.assertEqual(rows[-1]["metrics"]["blocked_requests"], 1)
        self.assertEqual(rows[3]["metrics"]["rate_limited_requests"], 2)
        self.assertEqual(rows[3]["metrics"]["error_rate"], 1)

    def test_source_recovers(self):
        rows = self.run_events([0, 0, 0, 10])
        self.assertEqual(rows[-1]["state"], "normal")
        self.assertEqual(rows[-1]["metrics"]["total_requests"], 1)

    def test_allowlist(self):
        rows = self.run_events([0, 0, 0], "trusted-client")
        self.assertEqual(rows[-1]["decision"], "allowlisted")
        self.assertEqual(rows[-1]["alerts"][0]["measurement"], 3)

    def test_global_only(self):
        self.config["global_threshold"] = 0
        row = self.run_events([1])[0]
        self.assertEqual(row["alerts"][0]["rule"], "B")
        self.assertEqual(row["state"], "normal")

    def test_label_isolation(self):
        rows = self.run_events([1, 1, 1])
        self.assertEqual(rows, self.run_events([1, 1, 1], label="attack"))
        self.assertNotIn("label", rows[0])

    def test_bad_input(self):
        for time in [-1, 0.5, "2", None, float("nan")]:
            with self.assertRaisesRegex(ValueError, "line 2"):
                self.run_events([1, time])
        with self.assertRaisesRegex(ValueError, "line 1"):
            list(read_events(["{}"]))

    def test_mixed_results(self):
        events = generate("mixed_attack", 42)
        self.assertEqual(events, generate("mixed_attack", 42))
        for threshold, missed, denied in [(30, 50, 0), (20, 43, 1)]:
            self.config.update(per_source_threshold=threshold, rate_limit_per_second=3)
            inputs = read_events(map(json.dumps, events))
            rows = list(process(inputs, self.config))
            summary = summarize("mixed", events, rows)
            self.assertEqual(summary["false_negatives"], missed)
            self.assertEqual(summary["false_positives"], denied)
            self.assertEqual(summary["blocked"], 300)


if __name__ == "__main__":
    unittest.main()
