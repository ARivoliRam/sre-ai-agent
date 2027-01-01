"""Environment-driven settings for the multi-agent runtime."""

from __future__ import annotations

import os
from dataclasses import dataclass

DEFAULT_MODEL_ID = "anthropic.claude-3-5-sonnet-20241022-v2:0"


def local_model_id() -> str:
    if not os.getenv("LOCAL_LLM_BASE_URL", "").strip():
        return ""
    return os.getenv("LOCAL_LLM_MODEL_ID", "").strip() or "google/gemma-4-e4b"


def _flag(name: str, default: str = "false") -> bool:
    return os.getenv(name, default).strip().lower() == "true"


def _number(name: str, default: float, cast=float):
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return cast(raw)
    except ValueError:
        return default


@dataclass(frozen=True)
class Settings:
    enabled: bool
    prompts_dir: str
    region: str
    prime_model_id: str
    incident_manager_model_id: str
    subagent_model_id: str
    prime_max_delegations: int
    incident_manager_max_delegations: int
    subagent_max_tool_calls: int
    request_max_tool_calls: int
    max_brief_chars: int
    max_reply_chars: int
    tool_result_max_chars: int
    max_output_tokens: int
    chat_deadline_seconds: float
    analysis_deadline_seconds: float
    directive_deadline_seconds: float
    final_answer_reserve_seconds: float
    specialist_max_seconds: float
    bedrock_connect_timeout_seconds: float
    bedrock_read_timeout_seconds: float
    bedrock_max_attempts: int
    mcp_startup_timeout_seconds: int
    charts_enabled: bool
    prometheus_url: str
    chart_max_series: int
    chart_max_points: int
    chart_max_per_request: int
    eks_cluster_name: str


def load_settings() -> Settings:
    local_id = local_model_id()
    default_model = os.getenv("BEDROCK_MODEL_ID", "").strip() or DEFAULT_MODEL_ID
    return Settings(
        enabled=_flag("MULTI_AGENT_ENABLED"),
        prompts_dir=os.getenv("PROMPTS_DIR", "/app/prompts"),
        region=os.getenv("AWS_REGION", "us-east-1"),
        prime_model_id=local_id or os.getenv("PRIME_MODEL_ID", "").strip() or default_model,
        incident_manager_model_id=local_id or os.getenv("INCIDENT_MANAGER_MODEL_ID", "").strip() or default_model,
        subagent_model_id=local_id or os.getenv("SUBAGENT_MODEL_ID", "").strip() or default_model,
        prime_max_delegations=_number("PRIME_MAX_DELEGATIONS", 3, int),
        incident_manager_max_delegations=_number("INCIDENT_MANAGER_MAX_DELEGATIONS", 6, int),
        subagent_max_tool_calls=_number("SUBAGENT_MAX_TOOL_CALLS", _number("MAX_TOOL_CALLS_PER_REQUEST", 5, int), int),
        request_max_tool_calls=_number("REQUEST_MAX_TOOL_CALLS", 60, int),
        max_brief_chars=_number("MAX_BRIEF_CHARS", 6000, int),
        max_reply_chars=_number("MAX_REPLY_CHARS", 6000, int),
        tool_result_max_chars=_number("TOOL_RESULT_MAX_CHARS", 12000, int),
        max_output_tokens=_number("MAX_OUTPUT_TOKENS", 0, int),
        chat_deadline_seconds=_number("CHAT_DEADLINE_SECONDS", 150.0),
        analysis_deadline_seconds=_number("ANALYSIS_DEADLINE_SECONDS", 240.0),
        directive_deadline_seconds=_number("DIRECTIVE_DEADLINE_SECONDS", 120.0),
        final_answer_reserve_seconds=_number("FINAL_ANSWER_RESERVE_SECONDS", 30.0),
        specialist_max_seconds=_number("SPECIALIST_MAX_SECONDS", 90.0),
        bedrock_connect_timeout_seconds=_number("BEDROCK_CONNECT_TIMEOUT_SECONDS", 5.0),
        bedrock_read_timeout_seconds=_number("BEDROCK_READ_TIMEOUT_SECONDS", 45.0),
        bedrock_max_attempts=_number("BEDROCK_MAX_ATTEMPTS", 3, int),
        mcp_startup_timeout_seconds=_number("MCP_STARTUP_TIMEOUT_SECONDS", 10, int),
        charts_enabled=_flag("CHARTS_ENABLED"),
        prometheus_url=os.getenv("PROMETHEUS_URL", "").strip().rstrip("/"),
        chart_max_series=_number("CHART_MAX_SERIES", 8, int),
        chart_max_points=_number("CHART_MAX_POINTS", 500, int),
        chart_max_per_request=_number("CHART_MAX_PER_REQUEST", 3, int),
        eks_cluster_name=os.getenv("EKS_CLUSTER_NAME", "").strip(),
    )
