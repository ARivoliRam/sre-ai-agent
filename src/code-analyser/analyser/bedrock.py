"""Bedrock model for the edit agent: one cached instance, prompt caching for the Claude generations that support it."""
from __future__ import annotations

import threading
from typing import Any

# Claude generations Bedrock rejects cachePoint blocks for; every other Claude is cached.
_NO_PROMPT_CACHE = ("claude-3-haiku", "claude-3-sonnet", "claude-3-opus", "claude-3-5-sonnet", "claude-v2", "claude-instant")

_cache: dict[tuple[str, str], Any] = {}
_lock = threading.Lock()


def supports_prompt_cache(model_id: str) -> bool:
    lowered = model_id.lower()
    return ("claude" in lowered or "anthropic" in lowered) and not any(m in lowered for m in _NO_PROMPT_CACHE)


def get_model(model_id: str, region: str) -> Any:
    with _lock:
        if (model_id, region) not in _cache:
            from strands.models import BedrockModel, CacheConfig

            kwargs: dict[str, Any] = {"region_name": region, "model_id": model_id}
            if supports_prompt_cache(model_id):
                kwargs["cache_config"] = CacheConfig(strategy="auto", tools_ttl=True)
            _cache[(model_id, region)] = BedrockModel(**kwargs)
        return _cache[(model_id, region)]
