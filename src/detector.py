class Detector:
    def __init__(self, config):
        self.config = config

    def detect(self, metrics, timestamp):
        alerts = []

        if metrics["per_source_requests"] > self.config["per_source_threshold"]:
            alerts.append({
                "rule": "A",
                "timestamp": timestamp,
                "measurement": metrics["per_source_requests"],
                "threshold": self.config["per_source_threshold"]
            })

        if metrics["total_requests"] > self.config["global_threshold"]:
            alerts.append({
                "rule": "B",
                "timestamp": timestamp,
                "measurement": metrics["total_requests"],
                "threshold": self.config["global_threshold"]
            })

        return alerts