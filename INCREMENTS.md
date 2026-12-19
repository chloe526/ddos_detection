# Increment log

The initial setup (caea6b1) includes the rolling metrics and their tests. The settings, datasets and decision logs were already committed together in 04e5b9a.

| Increment | Commit | Files added or updated |
|---|---|---|
| 1 | 00f16e7 | src/generate_traffic.py |
| 2 | 2afd90d | src/detector.py and tests/test_detector.py |
| 3 | 4753b20 | src/process_events.py and src/mitigation.py |
| 4 | Commit containing this log | src/evaluate.py, tests/test_pipeline.py, results/, report/, README.md and INCREMENTS.md |

The event processor connects the first three milestones, so I committed it with mitigation once both dependencies were in place.

| Increment | Assignment sections | Work and files | Check |
|---|---|---|---|
| 1. Offline pipeline | 1, 2, 6 | src/generate_traffic.py, data/*.jsonl and the reader, replay and CLI in src/process_events.py | Seed 42 produced 135, 210 and 510 ordered records. Invalid lines stop replay with a line number. |
| 2. Monitoring and detection | 3, 4 | Existing src/metrics.py, src/detector.py, thresholds in config/settings.json, window and alert logging in src/process_events.py, tests/test_metrics.py and tests/test_detector.py | Window boundary, both rules, global alert without mitigation and label isolation. |
| 3. Stateful mitigation | 5 | src/mitigation.py, rate and cooldown settings in config/settings.json, response codes and state logging in src/process_events.py | Tied requests, repeat violations, 429, 403, cooldown boundary, recovery and allowlist. |
| 4. Evaluation | Experiments A–D and report | src/evaluate.py, config/tuned_settings.json, logs/*_decisions.jsonl, results/, README.md and report/ | C and D use the same input. Lowering 30 to 20 reduced missed attack events from 50 to 43 and increased legitimate denials from 0 to 1. |

tests/test_pipeline.py covers the integration checks across all four increments. The README maps each experiment to its input and log.
