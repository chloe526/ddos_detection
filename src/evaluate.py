import csv
import json
from collections import Counter
from pathlib import Path

from src.process_events import replay


def percent(count, total):
    return f"{count / total:.2%}" if total else "N/A"


def summarize(name, events, decisions):
    counts = Counter()
    sources = set()
    start = detected = None
    for event, row in zip(events, decisions, strict=True):
        decision = row["decision"]
        denied = decision in ("blocked", "rate_limited")
        counts[decision] += 1
        counts[event["label"]] += 1
        rules = {alert["rule"] for alert in row["alerts"]}
        if rules:
            sources.add(row["client_id"])

        if event["label"] == "attack":
            if start is None:
                start = row["timestamp"]
            if detected is None and ("A" in rules or "B" in rules):
                detected = row["timestamp"] - start
            counts["missed"] += not denied
        else:
            counts["false_positive"] += denied

    legit = counts["legitimate"]
    attack = counts["attack"]
    return {
        "experiment": name,
        "events": len(events),
        "allowed": counts["allowed"] + counts["allowlisted"],
        "rate_limited": counts["rate_limited"],
        "blocked": counts["blocked"],
        "alerted_sources": len(sources),
        "detection_seconds": round(detected, 3) if detected is not None else "N/A",
        "legitimate_success": percent(legit - counts["false_positive"], legit),
        "attack_mitigation": percent(attack - counts["missed"], attack),
        "false_positives": counts["false_positive"],
        "fp_rate": percent(counts["false_positive"], legit),
        "false_negatives": counts["missed"],
        "fn_rate": percent(counts["missed"], attack)
    }


def plot(rows, title, top):
    received = Counter()
    denied = Counter()
    for row in rows:
        second = int(row["timestamp"])
        received[second] += 1
        denied[second] += row["decision"] in ("blocked", "rate_limited")

    parts = [f'<g transform="translate(60 {top})"><text font-weight="bold">{title}</text>']
    for value in range(0, 21, 5):
        y = 145 - value * 6
        parts.append(f'<path d="M0 {y}h630" stroke="#cbd5e1"/>'
                     f'<text x="-12" y="{y+4}" text-anchor="end">{value}</text>')
    for second, total in received.items():
        x = second * 14
        for amount, color in [(total, "#226680"), (denied[second], "#e67339")]:
            height = amount * 6
            parts.append(f'<rect x="{x}" y="{145-height}" width="12" '
                         f'height="{height}" fill="{color}"/>')
    for second in range(0, 46, 5):
        parts.append(f'<text x="{second*14}" y="164" text-anchor="middle">{second}</text>')
    return "".join(parts) + "</g>"


def run():
    Path("logs").mkdir(exist_ok=True)
    Path("results").mkdir(exist_ok=True)
    summaries = []
    graphs = []
    experiments = [
        ("A Normal", "normal", "normal", "settings"),
        ("B Flash crowd", "burst", "burst", "settings"),
        ("C Mixed", "mixed_attack", "attack", "settings"),
        ("D Tuned", "mixed_attack", "tuned", "tuned_settings")
    ]
    for name, pattern, log, config in experiments:
        source = f"data/{pattern}.jsonl"
        output = f"logs/{log}_decisions.jsonl"
        with open(f"config/{config}.json") as settings:
            replay(source, output, json.load(settings))
        with open(source) as data, open(output) as decisions:
            events = [json.loads(line) for line in data]
            rows = [json.loads(line) for line in decisions]
        summaries.append(summarize(name, events, rows))
        graphs.append(plot(rows, name, 85 + 195 * len(graphs)))

    with open("results/experiment_summary.csv", "w", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=summaries[0], lineterminator="\n")
        writer.writeheader()
        writer.writerows(summaries)

    with open("results/traffic.svg", "w") as output:
        print('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 740 880" '
              'font-family="Arial, sans-serif" font-size="14" fill="#172e43">'
              '<rect width="740" height="880" fill="white"/>'
              '<text x="60" y="28" font-size="20">Requests per second</text>'
              '<text x="60" y="50" fill="#226680">Blue = admitted</text>'
              '<text x="220" y="50" fill="#b64914">Orange = denied</text>'
              '<text x="390" y="50">Full bar = all requests</text>'
              + "".join(graphs) +
              '<text x="290" y="868">Simulated time (seconds)</text></svg>', file=output)


if __name__ == "__main__":
    run()
