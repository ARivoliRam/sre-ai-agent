# demo-api

Use the [GitHub setup guide](../../docs/code-analyser.md#local-github-and-openshell) before enabling this local demo. The deployment and Service illustrate an internal HTTP workload in the tars-demo namespace. The simulation reads the deployment from GitHub. There is no need to apply these manifests or cause an actual OOM.

Use values.yaml only as a Helm overlay on the local product values. The demo runbook allows one change, raising the memory limit from 128Mi to 256Mi. Keep the gateway credential read-only even when draft PRs are enabled.
