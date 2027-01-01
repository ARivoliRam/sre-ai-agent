"""Runtime settings, read once from the environment."""
from __future__ import annotations

import os
from dataclasses import dataclass

from psycopg.conninfo import make_conninfo

from .vuln_config import VulnConfig, parse_config


@dataclass(frozen=True)
class Settings:
    mode: str
    cluster: str
    environment: str
    policy_path: str
    migrations_path: str
    db_conninfo: str
    pool_max: int
    queue_url: str
    aws_region: str
    sqs_wait_seconds: int
    eval_batch: int
    signal_retention_days: int
    ado_org: str = ""
    ado_project: str = ""
    ado_pat: str = ""
    ado_resolved_state: str = "Done"
    ado_reopened_state: str = "Approved"
    ado_resolution: str = "Cannot Reproduce"
    ado_completed_states: frozenset = frozenset({"Done", "Removed", "Closed", "Resolved"})
    strands_url: str = ""
    # strands-agent stops calling tools after ANALYSIS_DEADLINE_SECONDS (240) but still writes its answer; observed runs reach ~300 s.
    # A shorter client timeout abandons a running analysis and the retry pays for a second one.
    investigate_timeout_seconds: int = 420
    code_analyser_url: str = ""
    # Clone, two model runs, checks, push and the pull request: a few minutes; a shorter client timeout would pay for a second run.
    code_timeout_seconds: int = 600
    outbox_max_attempts: int = 8
    reconcile_interval_seconds: int = 600
    # How often an open pull request is asked whether it was merged or abandoned (the Pull requests page shows what the engine knows).
    code_change_poll_seconds: int = 20
    strands_db_user: str = ""
    strands_db_password: str = ""
    strands_db_schema: str = "strands"
    # Bearer token that authorises runbook writes (the strands-agent proxy holds it). Empty keeps the runbook API read-only.
    runbook_write_token: str = ""
    # Operator limits of vulnerability management (VULNERABILITY_CONFIG, JSON); everything is off without it.
    vulnerability: VulnConfig = VulnConfig()

    @classmethod
    def from_env(cls) -> "Settings":
        env = os.environ
        conninfo = ""
        if env.get("DB_HOST"):
            conninfo = make_conninfo(
                host=env["DB_HOST"],
                port=env.get("DB_PORT", "5432"),
                dbname=env.get("DB_NAME", "incidents"),
                user=env["DB_USER"],
                password=env["DB_PASSWORD"],
                sslmode=env.get("DB_SSLMODE", "require"),
                connect_timeout="10",
            )
        return cls(
            mode=env.get("ENGINE_MODE", "shadow"),
            cluster=env.get("CLUSTER_NAME", "unknown"),
            environment=env.get("ENVIRONMENT_NAME", ""),
            policy_path=env.get("POLICY_PATH", "/app/policy/default.yaml"),
            migrations_path=env.get("MIGRATIONS_PATH", "/app/migrations"),
            db_conninfo=conninfo,
            pool_max=int(env.get("PG_POOL_MAX", "5")),
            queue_url=env.get("SIGNAL_QUEUE_URL", ""),
            aws_region=env.get("AWS_REGION", "us-east-1"),
            sqs_wait_seconds=int(env.get("SQS_WAIT_SECONDS", "10")),
            eval_batch=int(env.get("EVAL_BATCH", "200")),
            signal_retention_days=int(env.get("SIGNAL_RETENTION_DAYS", "14")),
            ado_org=env.get("ADO_ORG", ""),
            ado_project=env.get("ADO_PROJECT", ""),
            ado_pat=env.get("ADO_PAT", ""),
            ado_resolved_state=env.get("ADO_STATE_RESOLVED", "Done"),
            ado_reopened_state=env.get("ADO_STATE_REOPENED", "Approved"),
            ado_resolution=env.get("ADO_RESOLUTION", "Cannot Reproduce"),
            ado_completed_states=frozenset(
                s.strip() for s in env.get("ADO_COMPLETED_STATES", "Done,Removed,Closed,Resolved").split(",") if s.strip()
            ),
            strands_url=env.get("STRANDS_URL", ""),
            investigate_timeout_seconds=int(env.get("INVESTIGATE_TIMEOUT_SECONDS", "420")),
            code_analyser_url=env.get("CODE_ANALYSER_URL", ""),
            code_timeout_seconds=int(env.get("CODE_TIMEOUT_SECONDS", "600")),
            outbox_max_attempts=int(env.get("OUTBOX_MAX_ATTEMPTS", "8")),
            reconcile_interval_seconds=int(env.get("RECONCILE_INTERVAL_SECONDS", "600")),
            code_change_poll_seconds=int(env.get("CODE_CHANGE_POLL_SECONDS", "20")),
            strands_db_user=env.get("STRANDS_DB_USER", ""),
            strands_db_password=env.get("STRANDS_DB_PASSWORD", ""),
            strands_db_schema=env.get("STRANDS_DB_SCHEMA", "strands"),
            runbook_write_token=env.get("RUNBOOK_WRITE_TOKEN", ""),
            vulnerability=parse_config(env.get("VULNERABILITY_CONFIG")),
        )
