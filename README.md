# Offline DDoS detection

I used Python 3.13.9. The simulation, tests and SVG use only the standard library. All requests are records in local files. Nothing opens a port, sends traffic or waits for real time.

## Run from the project folder

```sh
python3 -m src.generate_traffic --seed 42
python3 -m src.evaluate
python3 -m unittest discover -s tests -v
```

The first command replaces the three datasets. The second replays A through D with fresh state for each run and replaces the logs, results/experiment_summary.csv and results/traffic.svg. Open the SVG in a browser. Each bar covers one second. The report describes the saved seed 42 runs.

To replay one file with a different config, use a separate output path.

```sh
python3 -m src.process_events data/mixed_attack.jsonl logs/custom.jsonl --config config/tuned_settings.json
```

## Inputs

All runs cover [0, 45) seconds. Three clients each make one GET per second unless listed below. Within each second, requests are evenly spaced starting at the whole second and rounded to milliseconds. The seed controls a 5% chance of /missing instead of /. Ties keep file order, which is ascending client number for generated data.

| Run | File under data/   | Changes                                                          | Events | Mean requests/s | Log under logs/        |
| --- | ------------------ | ---------------------------------------------------------------- | -----: | --------------: | ---------------------- |
| A   | normal.jsonl       | None                                                             |    135 |            3.00 | normal_decisions.jsonl |
| B   | burst.jsonl        | All three at 6/s during [10, 15)                                 |    210 |            4.67 | burst_decisions.jsonl  |
| C   | mixed_attack.jsonl | Client 3 at 10/s during [5, 45), client 2 at 4/s during [10, 15) |    510 |           11.33 | attack_decisions.jsonl |
| D   | mixed_attack.jsonl | Same file as C                                                   |    510 |           11.33 | tuned_decisions.jsonl  |

Only client 3's events starting at second 5 in C and D carry the attack label. Each JSON line needs a finite nonnegative timestamp in seconds, nonempty client_id, method and path strings, and a legitimate or attack label. The reader stops at the first invalid or out-of-order line and reports its number. Earlier decisions remain in the log. The reader validates the label and passes only the other four fields to the processor. Evaluation joins the original labels by row after replay.

## Settings and decisions

Edit config/settings.json for A–C or config/tuned_settings.json for D. Use positive values for the window, intervals, cooldown and integer limits. The tuned file changes only per_source_threshold from 30 to 20.

- window_seconds is 10. Counts include the incoming request and exclude events at or before t minus 10, including when earlier events were denied. Logged metrics include the current outcome. Error rate counts every 4xx, including 403, 404 and 429.
- Rule A fires above per_source_threshold. Rule B fires above global_threshold (80) and only raises an alert. Each matching event logs its own alerts. Alerted sources counts distinct IDs on rows with either alert, including global alerts.
- While A applies, admit up to rate_limit_per_second (3) suspicious requests in (t − 1, t]. Excess requests get 429. Count at most one violation per repeat_interval_seconds (5) per client. Violations persist across quiet periods. The second violation (violations_before_block) starts a 403 block for block_cooldown_seconds (30), including the triggering request.
- On the first event at or after expiry, reset the client's violations and admission history. Keep rolling monitoring history. A client returns to normal when unblocked and A is clear. IDs in allowlist bypass mitigation while still contributing to metrics and alerts.
- Admitted requests receive 200 for / or 404 otherwise. Both count as success for legitimate events. Detection time starts at the first attack event and ends at the first attack row with an alert. N/A means no relevant alert or no events in the denominator.

See [the increment log](INCREMENTS.md) and [the report](report/DDOS.pdf).
