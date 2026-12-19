import argparse
import json
import math

from src.detector import Detector
from src.metrics import RollingMetrics
from src.mitigation import Mitigation


def read_events(source):
    previous = 0
    for number, line in enumerate(source, 1):
        try:
            row = json.loads(line)
            event = {key: row[key] for key in ("timestamp", "client_id", "method", "path")}
            time = event["timestamp"]
            if type(time) not in (int, float) or not math.isfinite(time) or time < previous:
                raise ValueError("expected a finite, nondecreasing, nonnegative timestamp")
            for key in ("client_id", "method", "path"):
                if not isinstance(event[key], str) or not event[key].strip():
                    raise ValueError(f"invalid {key}")
            if row["label"] not in ("legitimate", "attack"):
                raise ValueError("invalid label")
        except (ValueError, TypeError, KeyError, OverflowError) as error:
            raise ValueError(f"line {number}: {error}") from error

        previous = time
        yield event


def process(events, config):
    window = RollingMetrics(config["window_seconds"])
    detector = Detector(config)
    mitigation = Mitigation(config)

    for event in events:
        time = event["timestamp"]
        client = event["client_id"]
        window.add_event(event)
        alerts = detector.detect(window.get_metrics(client), time)
        result = mitigation.decide(client, time, [alert["rule"] for alert in alerts])

        status = 200 if event["path"] == "/" else 404
        if result["decision"] == "rate_limited":
            status = 429
        elif result["decision"] == "blocked":
            status = 403

        # The window holds this same event, including its final outcome.
        event.update(result, status_code=status)
        yield dict(event, alerts=alerts, metrics=window.get_metrics(client))


def replay(source, output, config):
    with open(source) as events, open(output, "w") as log:
        for row in process(read_events(events), config):
            print(json.dumps(row, separators=(",", ":")), file=log)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("source")
    parser.add_argument("output")
    parser.add_argument("--config", default="config/settings.json")
    args = parser.parse_args()
    try:
        with open(args.config) as settings:
            replay(args.source, args.output, json.load(settings))
    except (OSError, ValueError, KeyError) as error:
        parser.error(str(error))
