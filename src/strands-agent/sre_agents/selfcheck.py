"""Startup validation and topology introspection."""

from __future__ import annotations

from typing import Any, Callable

from . import isolation, models, prompts
from .config import load_settings
from .mcp_sources import source_configured
from .registry import AGENTS, SUBAGENTS, agent_enabled, describe_profiles, spec_for
from .scope import RequestScope


def self_check() -> list[str]:
    problems: list[str] = []
    for stem in prompts.REQUIRED_PROMPTS:
        try:
            prompts.load_prompt(stem)
        except prompts.PromptMissing as exc:
            problems.append(str(exc))
    return problems


def describe_topology(*, connect: bool = True, client_factory: Callable[[str], Any] | None = None) -> dict[str, Any]:
    """Per-agent MCP source, model and the tools each mode would bind or withhold (for isolation checks)."""
    settings = load_settings()
    agents: dict[str, Any] = {}
    with RequestScope(
        endpoint="topology", profile="topology", deadline_seconds=30.0, client_factory=client_factory
    ) as scope:
        for name, spec in SUBAGENTS.items():
            entry: dict[str, Any] = {
                "enabled": agent_enabled(name),
                "display": spec.display,
                "source": spec.source,
                "configured": source_configured(spec.source),
                "model": settings.subagent_model_id,
                "prompt_cache": models.supports_prompt_cache(settings.subagent_model_id),
                "modes": {},
            }
            if connect and agent_enabled(name):
                for mode in spec.modes:
                    mode_spec = spec_for(name, mode)
                    if not source_configured(mode_spec.source):
                        continue
                    try:
                        tools = scope.connect(mode_spec.source)
                        selection = isolation.select_tools(mode_spec, mode, tools)
                        entry["modes"][mode] = {
                            "source": mode_spec.source,
                            "bound": selection.bound_names,
                            "withheld": sorted(selection.withheld),
                            "denied": sorted(selection.denied),
                            "dropped": sorted(selection.dropped),
                            "unlisted": sorted(selection.unlisted),
                            "allowlisted_but_missing": sorted(selection.missing),
                        }
                    except Exception as exc:
                        entry["error"] = " ".join(str(exc).split())[:200]
            agents[name] = entry
    return {
        "enabled": settings.enabled,
        "models": {
            "prime": settings.prime_model_id,
            "incident_manager": settings.incident_manager_model_id,
            "subagents": settings.subagent_model_id,
        },
        "prompt_cache": {
            "prime": models.supports_prompt_cache(settings.prime_model_id),
            "incident_manager": models.supports_prompt_cache(settings.incident_manager_model_id),
            "subagents": models.supports_prompt_cache(settings.subagent_model_id),
        },
        "agent_enabled": {name: agent_enabled(name) for name in AGENTS},
        "profiles": describe_profiles(),
        "subagents": agents,
    }
