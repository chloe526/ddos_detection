from collections import deque


class RollingMetrics:
    def __init__(self, window_seconds):
        self.window_seconds = window_seconds
        self.events = deque()

    def expire(self, timestamp):
        while self.events:
            oldest = self.events[0]

            if oldest["timestamp"] <= timestamp - self.window_seconds:
                self.events.popleft()
            else:
                break

    def add_event(self, event):
        self.expire(event["timestamp"])
        self.events.append(event)

    def get_metrics(self, client_id):
        total = len(self.events)

        per_source = sum(
            e["client_id"] == client_id
            for e in self.events
        )

        unique_sources = len({
            e["client_id"] for e in self.events
        })

        errors = sum(
            400 <= e.get("status_code", 0) < 500
            for e in self.events
        )

        rate_limited = sum(
            e.get("decision") == "rate_limited"
            for e in self.events
        )

        blocked = sum(
            e.get("decision") == "blocked"
            for e in self.events
        )

        return {
            "per_source_requests": per_source,
            "total_requests": total,
            "aggregate_rate": total / self.window_seconds,
            "unique_sources": unique_sources,
            "error_rate": errors / total if total else 0,
            "rate_limited_requests": rate_limited,
            "blocked_requests": blocked
        }