# Phase notes

## Phase 3

Isolation Forest was cut. Replay runs the modified z-score, the memory-leak slope rule, and the error-burst rule. There is no `modules/metrics/src/iforest.c` in this tree. `modules/metrics/data/golden-anomalies.json` expects one network spike, one error burst, and one leak.
