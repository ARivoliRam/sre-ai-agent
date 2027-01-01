---
name: sre-incident-management
description: Explain missing or duplicate Azure DevOps tickets, incident transitions, root-cause requests and vulnerability fix status in the SRE pipeline.
---
# Reconstruct an incident

Start with the incident ID or cluster, namespace, workload and time window. Build a UTC timeline from redacted signals, incident events, outbox attempts and ticket history. Use `docs/api.md` for available reads.

1. Check ingress and deduplication in `src/incident-engine/engine/bus.py` and `core.py`. A queued response confirms submission only. For missing processing check consumer failures and the dead-letter queue.
2. Resolve the effective policy using `engine/policy.py` and `policy/default.yaml` under that service. Compare severity, observation count, elapsed confirmation and ticket delays, grouping and recovery. Check overrides before recommending tuning.
3. Check effective mode. Shadow records intended actions. Switching to active can queue existing incidents for ticket creation. For active delivery inspect action, state, attempts, next attempt and last error. Check earlier pending actions and the remote ticket before considering replay.
4. Separate analyst findings from lifecycle decisions. For a proposed code change compare the evidence hash, current state, runbook and repository mapping. For vulnerability tasks follow `engine/vulns.py` and `docs/vulnerabilities.md`. A PR alone cannot establish that the running image changed.

Report the last confirmed step, first missing evidence and safest next check. Test policy changes against the fake clock and MemoryStore fixtures in `src/incident-engine/tests`. Include duplicate delivery and recovery cases.
