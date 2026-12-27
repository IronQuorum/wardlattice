# Continuous SOC evaluation and historical replay

Use `defense.soc_historical_replay.replay_metrics` with a tenant case journal, the existing SLA policy and one to 16 ordered checkpoints. Record the evaluation window and expected counts at each checkpoint. The replay compares the dashboard's included cases, completed triages and resolutions, reopens, human leads and disposition references with explicit expectations from the replay plan.

All checkpoints use one read-only journal snapshot. Future transitions are excluded from each checkpoint by its as-of timestamp. Store the plan and result digests with the data cutoff. Completion denominators are reported separately from included cases. Replaying process metrics does not exercise live detection, measure time to detect or establish case outcome quality.
