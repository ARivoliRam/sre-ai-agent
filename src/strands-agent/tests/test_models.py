"""Prompt caching: which model ids get cache points, and what the Bedrock request then contains."""

import pytest

from sre_agents import models

CACHED = [
    "eu.anthropic.claude-sonnet-4-5-20250929-v1:0",
    "anthropic.claude-3-7-sonnet-20250219-v1:0",
    "anthropic.claude-3-5-haiku-20241022-v1:0",
    "us.anthropic.claude-opus-4-1-20250805-v1:0",
    "eu.anthropic.claude-haiku-4-5-20251001-v1:0",
    "eu.anthropic.claude-sonnet-5-20270101-v1:0",
    "eu.anthropic.claude-sonnet-5-5",
    "arn:aws:bedrock:us-east-1:123456789012:inference-profile/us.anthropic.claude-sonnet-4-5-20250929-v1:0",
]
UNCACHED = [
    "anthropic.claude-3-haiku-20240307-v1:0",
    "anthropic.claude-3-sonnet-20240229-v1:0",
    "anthropic.claude-3-opus-20240229-v1:0",
    "anthropic.claude-3-5-sonnet-20241022-v2:0",
    "anthropic.claude-v2:1",
    "anthropic.claude-instant-v1",
    "eu.amazon.nova-pro-v1:0",
    "arn:aws:bedrock:us-east-1:123456789012:application-inference-profile/abc123",
    "fake-model",
]
TOOL_SPECS = [{"name": "query", "description": "q", "inputSchema": {"json": {"type": "object", "properties": {}}}}]
MESSAGES = [{"role": "user", "content": [{"text": "hello"}]}]


def cache_points(request: dict) -> int:
    blocks = [*request["system"], *request["toolConfig"]["tools"], *request["messages"][-1]["content"]]
    return sum(1 for block in blocks if "cachePoint" in block)


@pytest.fixture
def fresh_models(monkeypatch):
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    monkeypatch.setattr(models, "_cache", {})
    return models


@pytest.mark.parametrize("model_id", CACHED)
def test_claude_models_bedrock_can_cache_are_cached(model_id):
    assert models.supports_prompt_cache(model_id) is True


@pytest.mark.parametrize("model_id", UNCACHED)
def test_legacy_claude_and_non_claude_models_never_get_cache_points(model_id):
    assert models.supports_prompt_cache(model_id) is False


@pytest.mark.parametrize("model_id", CACHED[:2])
def test_a_cached_model_marks_system_tools_and_last_message(fresh_models, model_id):
    model = fresh_models.get_model(model_id)
    assert model.get_config()["cache_config"].strategy == "auto"
    request = model.format_request(MESSAGES, TOOL_SPECS, [{"text": "You are an agent."}])
    assert cache_points(request) == 3


@pytest.mark.parametrize("model_id", UNCACHED[:1] + UNCACHED[6:7])
def test_an_uncached_model_request_carries_no_cache_point(fresh_models, model_id):
    model = fresh_models.get_model(model_id)
    assert model.get_config().get("cache_config") is None
    request = model.format_request(MESSAGES, TOOL_SPECS, [{"text": "You are an agent."}])
    assert cache_points(request) == 0


def test_every_role_shares_one_client_per_model_id(fresh_models):
    first = fresh_models.get_model(CACHED[0])
    assert fresh_models.get_model(CACHED[0]) is first
    assert fresh_models.get_model(CACHED[1]) is not first


def test_the_output_limit_is_the_models_own_unless_one_is_configured(fresh_models, monkeypatch):
    monkeypatch.delenv("MAX_OUTPUT_TOKENS", raising=False)
    # get_config() resolves SDK defaults, including 64000 for this model.
    # Check that our factory did not override the model's own limit.
    assert fresh_models.get_model(CACHED[0]).config.get("max_tokens") is None
    monkeypatch.setattr(models, "_cache", {})
    monkeypatch.setenv("MAX_OUTPUT_TOKENS", "12000")
    assert fresh_models.get_model(CACHED[0]).get_config()["max_tokens"] == 12000


def test_bedrock_calls_have_bounded_waits_and_retries(fresh_models, monkeypatch):
    for name in ("BEDROCK_CONNECT_TIMEOUT_SECONDS", "BEDROCK_READ_TIMEOUT_SECONDS", "BEDROCK_MAX_ATTEMPTS"):
        monkeypatch.delenv(name, raising=False)
    config = fresh_models.get_model(CACHED[0]).client.meta.config
    assert (config.connect_timeout, config.read_timeout) == (5, 45)  # the SDK's own default would be a 120s read
    assert config.retries["mode"] == "standard" and config.retries["total_max_attempts"] == 3
    assert config.tcp_keepalive is True and config.max_pool_connections == 32
    assert "strands-agents" in config.user_agent_extra


def test_the_bedrock_waits_follow_the_environment(fresh_models, monkeypatch):
    monkeypatch.setenv("BEDROCK_CONNECT_TIMEOUT_SECONDS", "2")
    monkeypatch.setenv("BEDROCK_READ_TIMEOUT_SECONDS", "20")
    monkeypatch.setenv("BEDROCK_MAX_ATTEMPTS", "2")
    config = fresh_models.get_model(CACHED[1]).client.meta.config
    assert (config.connect_timeout, config.read_timeout, config.retries["total_max_attempts"]) == (2, 20, 2)


def test_every_bedrock_request_closes_its_connection_so_no_idle_one_is_ever_reused(fresh_models):
    from types import SimpleNamespace

    model = fresh_models.get_model(CACHED[0])
    request = SimpleNamespace(headers={})
    model.client.meta.events.emit("before-send.bedrock-runtime.ConverseStream", request=request)
    assert request.headers["Connection"] == "close"


def test_local_gemma_overrides_bedrock_roles(fresh_models, monkeypatch):
    from strands.models.openai import OpenAIModel

    monkeypatch.setenv("LOCAL_LLM_BASE_URL", "http://host.docker.internal:1234/v1")
    monkeypatch.delenv("LOCAL_LLM_MODEL_ID", raising=False)
    monkeypatch.setenv("PRIME_MODEL_ID", CACHED[0])
    monkeypatch.setenv("MAX_OUTPUT_TOKENS", "512")
    settings = fresh_models.load_settings()
    assert {settings.prime_model_id, settings.subagent_model_id, settings.incident_manager_model_id} == {"google/gemma-4-e4b"}
    model = fresh_models.get_model(CACHED[0])
    assert isinstance(model, OpenAIModel)
    assert model.get_config()["model_id"] == "google/gemma-4-e4b"
    assert model.get_config()["params"]["max_tokens"] == 512
    assert not fresh_models._cache


def test_aws_region_default_and_override(monkeypatch):
    monkeypatch.delenv("AWS_REGION", raising=False)
    assert models.load_settings().region == "us-east-1"
    monkeypatch.setenv("AWS_REGION", "us-west-2")
    assert models.load_settings().region == "us-west-2"
