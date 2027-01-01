"""Bedrock model factory, one cached instance per model id, with prompt caching wherever Bedrock supports it."""

from __future__ import annotations

import os
import threading
from typing import Any

from botocore.config import Config as BotocoreConfig

from .bedrock_timing import instrument
from .config import Settings, load_settings, local_model_id

# Claude generations Bedrock rejects cachePoint blocks for; every other Claude (incl. future ones) is cached.
_NO_PROMPT_CACHE = ("claude-3-haiku", "claude-3-sonnet", "claude-3-opus", "claude-3-5-sonnet", "claude-v2", "claude-instant")

_cache: dict[str, Any] = {}
_lock = threading.Lock()


def prompt_cache_strategy(model_id: str) -> str | None:
    """'anthropic' for Claude models Bedrock can cache; None for legacy Claude, Nova and unrecognised ids."""
    lowered = model_id.lower()
    if "claude" not in lowered and "anthropic" not in lowered:
        return None
    return None if any(marker in lowered for marker in _NO_PROMPT_CACHE) else "anthropic"


def supports_prompt_cache(model_id: str) -> bool:
    return prompt_cache_strategy(model_id) is not None


def client_config(settings: Settings) -> BotocoreConfig:
    """Bounded waits for Bedrock: a connection that goes quiet is abandoned and retried in seconds, not after the SDK's 120s."""
    return BotocoreConfig(
        connect_timeout=settings.bedrock_connect_timeout_seconds,
        read_timeout=settings.bedrock_read_timeout_seconds,
        retries={"mode": "standard", "total_max_attempts": max(1, settings.bedrock_max_attempts)},
        tcp_keepalive=True,
        max_pool_connections=32,
    )


def _close_after_response(request: Any, **_: Any) -> None:
    """A pooled connection idle for minutes is dropped silently by the network, and its first request then hangs until the read timeout."""
    request.headers["Connection"] = "close"


def get_model(model_id: str) -> Any:
    local_id = local_model_id()
    if local_id:
        from strands.models.openai import OpenAIModel

        limit = load_settings().max_output_tokens
        return OpenAIModel(
            model_id=local_id,
            client_args={
                "base_url": os.environ["LOCAL_LLM_BASE_URL"].strip(),
                "api_key": os.getenv("LOCAL_LLM_API_KEY") or "lm-studio",
                "max_retries": 0,
            },
            params={"max_tokens": limit} if limit > 0 else {},
        )
    with _lock:
        model = _cache.get(model_id)
        if model is None:
            from strands.models import BedrockModel, CacheConfig

            settings = load_settings()
            kwargs: dict[str, Any] = {
                "region_name": settings.region, "model_id": model_id, "boto_client_config": client_config(settings),
            }
            if settings.max_output_tokens > 0:
                kwargs["max_tokens"] = settings.max_output_tokens
            if supports_prompt_cache(model_id):
                kwargs["cache_config"] = CacheConfig(strategy="auto", tools_ttl=True)
            model = BedrockModel(**kwargs)
            model.client.meta.events.register("before-send.bedrock-runtime.*", _close_after_response)
            instrument(model.client)
            _cache[model_id] = model
        return model
