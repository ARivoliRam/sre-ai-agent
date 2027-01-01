"""Runtime settings, read once from the environment."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field


MERGE_STRATEGIES = ("squash", "noFastForward", "rebase", "rebaseMerge")


def _flag(value: str, default: bool) -> bool:
    return default if value == "" else value.strip().lower() in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class Settings:
    ado_org: str
    ado_project: str
    ado_repo: str
    ado_pat: str
    target_branch: str = "master"
    branch_prefix: str = "sre-agent/"
    # Safe by default: the diff is produced and reported, nothing is pushed until an operator turns this off.
    dry_run: bool = True
    max_open_prs: int = 3
    recipes_path: str = "/app/recipes/default.yaml"
    # Base URL of the incident engine. When set, runbooks come from its table (and recipes_path is unused); empty reads recipes_path.
    runbooks_url: str = ""
    runbooks_ttl_seconds: float = 30.0
    workspace_root: str = "/workspace"
    model_id: str = "us.anthropic.claude-sonnet-5-5"
    region: str = "us-east-1"
    agent_deadline_seconds: int = 240
    agent_max_tool_calls: int = 40
    git_author_name: str = "SRE Agent"
    git_author_email: str = "sre-agent@invalid"
    reviewer_ids: tuple[str, ...] = ()
    terraform_bin: str = "terraform"
    # What the Renovate runner of this release is set up to do (informational: the Code Analyser Agent reports it).
    renovate_repositories: tuple[str, ...] = ()
    renovate_schedule: str = ""
    renovate_dry_run: bool = True
    renovate_branch_prefix: str = "renovate/"
    # Where the analyser finds the Renovate CronJob to read its runs. Starting a run needs renovate_trigger_enabled (default off) and the chart's `create jobs` verb.
    renovate_namespace: str = ""
    renovate_cronjob: str = "renovate"
    renovate_trigger_enabled: bool = False
    renovate_trigger_min_interval: int = 900
    # Automatic review of pull requests (Renovate's and the analyser's own): one evidence comment per pull request and commit once the build validation has
    # settled. Off by default; in dry run it only records the comment it would post (GET /v1/reviews).
    pr_review_enabled: bool = False
    pr_review_dry_run: bool = True
    pr_review_poll_seconds: int = 120
    pr_review_min_wait_seconds: int = 180
    pr_review_settle_timeout_seconds: int = 1800
    pr_review_max_per_hour: int = 6
    # Which pull requests it reviews: Renovate's, and the ones the analyser opens itself (incident fixes and version updates).
    pr_review_kinds: tuple[str, ...] = ("renovate", "sre-agent")
    # Completing the pull requests a person approved (same kinds as the review): off by default; in dry run it only records what it would complete or merge.
    pr_merge_enabled: bool = False
    pr_merge_dry_run: bool = True
    pr_merge_poll_seconds: int = 600
    pr_merge_max_per_hour: int = 4
    pr_merge_kinds: tuple[str, ...] = ("renovate", "sre-agent")
    pr_merge_strategy: str = "squash"
    pr_merge_delete_source_branch: bool = True
    # When the target branch moved and an approved pull request conflicts: merge the target into the branch and let a model resolve the hunks (a person confirms).
    pr_merge_resolve_conflicts: bool = True
    # Latest-version lookups at a private Terraform registry (host and bearer token); empty looks up the public registry only.
    registry_private_host: str = ""
    registry_token: str = ""
    # Package version lookups for a .NET major upgrade: a private NuGet feed (URL and basic credentials, sent to that URL only); empty uses nuget.org.
    nuget_feed_url: str = ""
    nuget_username: str = ""
    nuget_password: str = ""
    # The biggest version step a requested update may take (patch, minor or major); a request can only lift it with allow_major.
    update_max_bump: str = "minor"
    # OpenShell sandbox for the clone and the checks (off by default; any sandbox failure falls back to the local checkout in this pod).
    openshell_enabled: bool = False
    openshell_endpoint: str = ""
    openshell_workspace: str = "default"
    openshell_image: str = ""
    # Names of the OpenShell providers to attach: they hold the Azure DevOps credential, which the gateway injects only for approved endpoints.
    openshell_providers: tuple[str, ...] = ()
    # Sandbox image that carries the CodeQL bundle (sandbox/Dockerfile.codeql): empty switches the CodeQL scan off.
    openshell_codeql_image: str = ""
    codeql_timeout_seconds: float = 1500.0
    openshell_tls_ca: str = ""
    openshell_tls_cert: str = ""
    openshell_tls_key: str = ""
    openshell_timeout_seconds: float = 120.0

    provider: str = "ado"
    github_owner: str = ""
    github_repo: str = ""
    github_token: str = field(default="", repr=False)
    publish_token: str = field(default="", repr=False)
    openshell_required: bool = False
    local_llm_url: str = ""
    local_llm_model: str = ""
    github_demo: bool = False

    @property
    def repository(self) -> str:
        return self.github_repo if self.provider == "github" else self.ado_repo

    @property
    def configured(self) -> bool:
        if self.local_llm_url and not self.local_llm_model:
            return False
        if self.openshell_required and not all((self.openshell_enabled, self.openshell_endpoint, self.openshell_image,
                                                self.openshell_providers, self.openshell_tls_ca, self.openshell_tls_cert, self.openshell_tls_key)):
            return False
        if self.provider == "github":
            return bool(self.openshell_required and self.github_token
                        and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}", self.github_owner)
                        and re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", self.github_repo)
                        and self.github_repo not in {".", ".."}
                        and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*/", self.branch_prefix)
                        and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]*", self.target_branch)
                        and ".." not in self.target_branch
                        and (self.dry_run or (re.fullmatch(r"[!-~]{32,256}", self.publish_token) and self.publish_token != self.github_token))
                        and not (self.pr_review_enabled or self.pr_merge_enabled or self.renovate_trigger_enabled))
        if self.provider != "ado" or self.github_demo:
            return False
        return bool(self.ado_org and self.ado_project and self.ado_repo and self.ado_pat)

    @classmethod
    def from_env(cls) -> "Settings":
        env = os.environ
        return cls(
            provider=env.get("REPO_PROVIDER", "ado"),
            github_owner=env.get("GITHUB_OWNER", ""),
            github_repo=env.get("GITHUB_REPOSITORY", ""),
            github_token=env.get("GITHUB_TOKEN", ""),
            publish_token=env.get("GITHUB_PUBLISH_APPROVAL", ""),
            github_demo=_flag(env.get("GITHUB_DEMO", ""), False),
            openshell_required=_flag(env.get("OPENSHELL_REQUIRED", ""), False),
            local_llm_url=env.get("LOCAL_LLM_BASE_URL", "").strip(),
            local_llm_model=env.get("LOCAL_LLM_MODEL_ID", "").strip(),
            ado_org=env.get("ADO_ORG", ""),
            ado_project=env.get("ADO_PROJECT", ""),
            ado_repo=env.get("ADO_REPO", ""),
            ado_pat=env.get("ADO_PAT", ""),
            target_branch=env.get("TARGET_BRANCH", "master"),
            branch_prefix=env.get("BRANCH_PREFIX", "sre-agent/"),
            dry_run=_flag(env.get("DRY_RUN", ""), True),
            max_open_prs=int(env.get("MAX_OPEN_PRS", "3")),
            recipes_path=env.get("RECIPES_PATH", "/app/recipes/default.yaml"),
            runbooks_url=env.get("RUNBOOKS_URL", "").strip(),
            runbooks_ttl_seconds=float(env.get("RUNBOOKS_TTL_SECONDS", "30")),
            workspace_root=env.get("WORKSPACE_ROOT", "/workspace"),
            model_id=env.get("BEDROCK_MODEL_ID", cls.model_id),
            region=env.get("AWS_REGION", cls.region),
            agent_deadline_seconds=int(env.get("AGENT_DEADLINE_SECONDS", "240")),
            agent_max_tool_calls=int(env.get("AGENT_MAX_TOOL_CALLS", "40")),
            git_author_name=env.get("GIT_AUTHOR_NAME", "SRE Agent"),
            git_author_email=env.get("GIT_AUTHOR_EMAIL", "sre-agent@invalid"),
            reviewer_ids=tuple(s.strip() for s in env.get("REVIEWER_IDS", "").split(",") if s.strip()),
            terraform_bin=env.get("TERRAFORM_BIN", "terraform"),
            renovate_repositories=tuple(s.strip() for s in env.get("RENOVATE_REPOSITORIES", "").split(",") if s.strip()),
            renovate_schedule=env.get("RENOVATE_SCHEDULE", "").strip(),
            renovate_dry_run=_flag(env.get("RENOVATE_DRY_RUN", ""), True),
            renovate_branch_prefix=env.get("RENOVATE_BRANCH_PREFIX", "renovate/"),
            renovate_namespace=env.get("RENOVATE_NAMESPACE", "").strip(),
            renovate_cronjob=env.get("RENOVATE_CRONJOB", "renovate").strip() or "renovate",
            renovate_trigger_enabled=_flag(env.get("RENOVATE_TRIGGER_ENABLED", ""), False),
            renovate_trigger_min_interval=int(env.get("RENOVATE_TRIGGER_MIN_INTERVAL_SECONDS", "900")),
            pr_review_enabled=_flag(env.get("PR_REVIEW_ENABLED", ""), False),
            pr_review_dry_run=_flag(env.get("PR_REVIEW_DRY_RUN", ""), True),
            pr_review_poll_seconds=int(env.get("PR_REVIEW_POLL_SECONDS", "120")),
            pr_review_min_wait_seconds=int(env.get("PR_REVIEW_MIN_WAIT_SECONDS", "180")),
            pr_review_settle_timeout_seconds=int(env.get("PR_REVIEW_SETTLE_TIMEOUT_SECONDS", "1800")),
            pr_review_max_per_hour=int(env.get("PR_REVIEW_MAX_PER_HOUR", "6")),
            pr_review_kinds=tuple(k for k in (s.strip() for s in env.get("PR_REVIEW_KINDS", "").split(",")) if k in ("renovate", "sre-agent")) or ("renovate", "sre-agent"),
            pr_merge_enabled=_flag(env.get("PR_MERGE_ENABLED", ""), False),
            pr_merge_dry_run=_flag(env.get("PR_MERGE_DRY_RUN", ""), True),
            pr_merge_poll_seconds=int(env.get("PR_MERGE_POLL_SECONDS", "600")),
            pr_merge_max_per_hour=int(env.get("PR_MERGE_MAX_PER_HOUR", "4")),
            pr_merge_kinds=tuple(k for k in (s.strip() for s in env.get("PR_MERGE_KINDS", "").split(",")) if k in ("renovate", "sre-agent")) or ("renovate", "sre-agent"),
            pr_merge_strategy=env.get("PR_MERGE_STRATEGY", "squash").strip() if env.get("PR_MERGE_STRATEGY", "squash").strip() in MERGE_STRATEGIES else "squash",
            pr_merge_delete_source_branch=_flag(env.get("PR_MERGE_DELETE_SOURCE_BRANCH", ""), True),
            pr_merge_resolve_conflicts=_flag(env.get("PR_MERGE_RESOLVE_CONFLICTS", ""), True),
            registry_private_host=env.get("REGISTRY_PRIVATE_HOST", "").strip(),
            registry_token=env.get("REGISTRY_TOKEN", "").strip(),
            nuget_feed_url=env.get("NUGET_FEED_URL", "").strip(),
            nuget_username=env.get("NUGET_USERNAME", "").strip(),
            nuget_password=env.get("NUGET_PASSWORD", "").strip(),
            update_max_bump=env.get("UPDATE_MAX_BUMP", "minor").strip() if env.get("UPDATE_MAX_BUMP", "minor").strip() in ("patch", "minor", "major") else "minor",
            openshell_enabled=_flag(env.get("OPENSHELL_ENABLED", ""), False),
            openshell_endpoint=env.get("OPENSHELL_ENDPOINT", "").strip(),
            openshell_workspace=env.get("OPENSHELL_WORKSPACE", "default").strip() or "default",
            openshell_image=env.get("OPENSHELL_IMAGE", "").strip(),
            openshell_codeql_image=env.get("OPENSHELL_CODEQL_IMAGE", "").strip(),
            codeql_timeout_seconds=float(env.get("CODEQL_TIMEOUT_SECONDS", "1500")),
            openshell_providers=tuple(s.strip() for s in env.get("OPENSHELL_PROVIDERS", "").split(",") if s.strip()),
            openshell_tls_ca=env.get("OPENSHELL_TLS_CA", "").strip(),
            openshell_tls_cert=env.get("OPENSHELL_TLS_CERT", "").strip(),
            openshell_tls_key=env.get("OPENSHELL_TLS_KEY", "").strip(),
            openshell_timeout_seconds=float(env.get("OPENSHELL_TIMEOUT_SECONDS", "120")),
        )
