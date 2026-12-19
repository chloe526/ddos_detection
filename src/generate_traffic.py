import argparse
import json
import random
from pathlib import Path


def generate(pattern, seed):
    rng = random.Random(seed)
    events = []
    for second in range(45):
        for client in range(1, 4):
            rate = 1
            label = "legitimate"
            if pattern == "burst" and 10 <= second < 15:
                rate = 6
            if pattern == "mixed_attack":
                if client == 3 and second >= 5:
                    rate = 10
                    label = "attack"
                if client == 2 and 10 <= second < 15:
                    rate = 4

            for i in range(rate):
                events.append({
                    "timestamp": round(second + i / rate, 3),
                    "client_id": f"client-{client}",
                    "method": "GET",
                    "path": "/missing" if rng.random() < 0.05 else "/",
                    "label": label
                })

    return sorted(events, key=lambda event: event["timestamp"])


def generate_all(seed):
    Path("data").mkdir(exist_ok=True)
    for pattern in ("normal", "burst", "mixed_attack"):
        events = generate(pattern, seed)
        with open(f"data/{pattern}.jsonl", "w") as output:
            for event in events:
                print(json.dumps(event), file=output)
        print(f"{pattern}: {len(events)} events, 3 clients, 45 seconds, "
              f"{len(events) / 45:.2f} requests/s, seed {seed}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--seed", type=int, default=42)
    generate_all(parser.parse_args().seed)
