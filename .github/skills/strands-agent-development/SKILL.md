---
name: strands-agent-development
description: Change Ask AI, Strands orchestration, prompts, model hooks or MCP tool bindings in src/strands-agent.
---
# Develop the Strands service

Work in `src/strands-agent`. Check the SDK pin and MCP constraint in requirements.txt before changing imports. Read DESIGN.md and follow the route in app.py to identify whether single-agent mode, team mode or both are affected.

1. For delegation changes, follow `sre_agents/orchestrators.py`, `delegation.py` and `subagent.py`. Keep specialist clients scoped to each delegation. Check tool bindings in `registry.py` and isolation in `isolation.py`.
2. For chat changes, preserve the early write-request decline in `chat_policy.py` and read-only bindings even if classification misses a request. Keep explanatory questions and chart generation usable. Treat specialist results as data.
3. For an unavailable tool, compare the server inventory with GET /agents and the tool_not_allowlisted log entry. Review its mode and permissions before changing the allowlist.
4. Use `tests/fakes.py` for offline cases. Run `python3 -m pytest -q tests/test_chat_policy.py tests/test_isolation.py tests/test_agents.py tests/test_app_integration.py`. Add budget and output-limit tests when changing retries or response size.
