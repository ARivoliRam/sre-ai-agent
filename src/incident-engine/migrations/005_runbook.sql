-- Runbooks: the operator-written rules the code analyser works inside (what it may change, where, how far, and what the model is told).
-- `spec` is the whole runbook as the form shows it; the engine validates it before it is stored (engine/runbooks.py).

CREATE TABLE runbook (
    name       text PRIMARY KEY,
    version    integer     NOT NULL,
    spec       jsonb       NOT NULL,
    created_by text        NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_by text        NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- Append-only: one row per create, update and delete, with the document as it was after (or, for a delete, before) the change.
CREATE TABLE runbook_history (
    id      bigserial PRIMARY KEY,
    name    text        NOT NULL,
    version integer     NOT NULL,
    action  text        NOT NULL,
    spec    jsonb       NOT NULL,
    actor   text        NOT NULL,
    at      timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX runbook_history_name ON runbook_history (name, id DESC);

-- The runbook the analyser shipped with, so a fresh environment keeps the behaviour it had before runbooks lived here.
INSERT INTO runbook (name, version, spec, created_by, updated_by) VALUES (
    'oom-memory-increase',
    1,
    $spec${
      "name": "oom-memory-increase",
      "description": "A platform workload is OOMKilled: raise the memory limit it is configured with.",
      "enabled": true,
      "mode": "pr",
      "match": {
        "failure_families": ["oom"],
        "namespaces": ["monitoring", "kyverno", "keda", "trivy-system", "kube-system", "azuredevops", "sre-agent", "cert-manager", "external-secrets"],
        "workloads": ["*"]
      },
      "paths": {
        "allow": ["eks/*.tf", "eks/files/**", "eks/env/{environment}/vars.tfvars"],
        "deny": ["eks/files/grafana/**", "eks/docs/**"]
      },
      "max_files": 2,
      "max_changed_lines": 4,
      "quantity": {"resource": "memory", "key_patterns": ["memory"], "max_factor": 2, "absolute_max": "8Gi"},
      "instructions": "A container of the failing workload is killed for exceeding its memory limit. Find where this repository sets that workload's memory limit (Helm values under eks/files, an inline values block in a .tf file, or a variable in the environment's vars.tfvars) and raise only that value. If a memory request sits next to the limit and is equal to it, raise both.\nChoose the new value from the evidence: roughly 1.5 times the old limit, rounded to a common size such as 256Mi, 512Mi or 1Gi."
    }$spec$::jsonb,
    'seed',
    'seed'
);

INSERT INTO runbook_history (name, version, action, spec, actor)
SELECT name, version, 'create', spec, created_by FROM runbook WHERE name = 'oom-memory-increase';
