---
name: sre-agent
description: Trace cross-service changes, debug packaging, and check builds or releases in the sre-ops-agent repository.
---
# Work across the SRE platform

Use repository-relative paths. Start with the affected producer and follow the data into its consumer.

- For pod signals, compare `engine_payload` in `src/k8sengine/app.py` with `src/incident-engine/engine/events.py`. Check active-set sync separately from individual events.
- For ticket and analysis actions, follow `core.py` through `outbox.py` in that engine directory. Compare `store.py` with `pg_store.py` and check migrations when persisted fields change.
- For the UI, edit `src/strands-agent/frontend/index.html` and check packaging in `src/strands-ui/Dockerfile`.
- For configuration, trace Terraform inputs through `terraform/modules/sre-agent/chart.tf`, umbrella chart values, subchart templates and application environment parsing. Check which layer overrides defaults.

Run Python tests from each affected component directory with its own dependencies and `python3 -m pytest tests -q`. Separate processes avoid collisions between modules named app. For infrastructure changes run `bash tools/test-chart.sh` and `bash tools/test-terraform.sh` from the root. Terraform initialization may fetch providers.

For release work compare VERSION, chart version, appVersion, dependencies and image tags. Check release note generation with `python3 -m unittest discover -s tools/tests`. Inspect `tools/release.sh` before use and keep publishing separate from local validation.
