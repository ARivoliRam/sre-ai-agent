"""System prompt loading and assembly."""

from __future__ import annotations

import os
import threading

from .config import load_settings

REQUIRED_PROMPTS = ("prime", "incident_manager", "prometheus", "grafana", "azure_devops", "kubernetes", "kubernetes_eks", "code_analyser", "cve_remediation")


class PromptMissing(RuntimeError):
    pass


_cache: dict[str, str] = {}
_lock = threading.Lock()


def clear_cache() -> None:
    with _lock:
        _cache.clear()


def load_prompt(stem: str) -> str:
    path = os.path.join(load_settings().prompts_dir, f"{stem}.md")
    with _lock:
        cached = _cache.get(path)
    if cached is not None:
        return cached
    try:
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
    except OSError as exc:
        raise PromptMissing(f"prompt file {path} cannot be read: {exc}") from exc
    if not text.strip():
        raise PromptMissing(f"prompt file {path} is empty")
    with _lock:
        _cache[path] = text
    return text


def build_system_prompt(
    stem: str,
    *,
    display: str,
    model_id: str,
    mode: str,
    delegates: str = "",
    team: list[tuple[str, str]] | None = None,
    budget: str = "",
    facts: tuple[str, ...] = (),
) -> str:
    text = load_prompt(stem).replace("{{DELEGATES}}", delegates)
    lines = [
        "---",
        "",
        "## Runtime configuration (ground truth)",
        "",
        f"- Agent: {display}",
        f"- Mode: `{mode}`",
        f"- Bedrock model: `{model_id}` (region `{load_settings().region}`)",
    ]
    if team:
        lines.append("- Team models: " + ", ".join(f"{name} `{team_model}`" for name, team_model in team))
    if budget:
        lines.append(f"- {budget}")
    lines.extend(f"- {fact}" for fact in facts)
    lines.append("- Only the tools attached to you exist for you; treat any other tool as absent.")
    return text.rstrip() + "\n\n" + "\n".join(lines) + "\n"
