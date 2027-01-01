import pytest
from fastapi.testclient import TestClient
from test_app_integration import app_on  # noqa: F401  (fixture)

from sre_agents import build_routing_hints, code_change_intent, describe_topology, prime_chat
from sre_agents.registry import AGENTS, PROFILES, available_edges

READ = [
    "find_incidents", "get_dependency_change", "get_dependency_vulnerabilities", "get_pr_build_errors", "get_pr_checks", "get_pr_diff", "get_pull_request", "latest_version", "list_apps", "list_pull_requests",
    "list_version_pins", "renovate_get_results", "renovate_runs", "renovate_status", "resolve_app",
]
WRITE = ["codeql_scan", "renovate_scan", "renovate_trigger", "request_incident_fix", "request_major_upgrade", "request_renovate_run", "request_version_update"]
ASK = [("ask_code_analyser_agent", {"task": "which repository does the monitoring namespace come from?"})]


def run(world, intent=False, script=None):
    world.scripts = {"Prime Agent": [ASK, "done"], "Code Analyser Agent": script or [[("list_apps", {})], "STATUS: ok\neks-infra -> demo"]}
    scope = world.scope("chat")
    scope.code_intent = intent
    assert prime_chat("which repo?", scope=scope) == "done"
    return scope


def test_the_agent_answers_lookups_with_read_tools_only(world):
    scope = run(world)
    assert world.called_tools() == ["list_apps"] and scope.agents_used == ["prime", "code_analyser"]
    agent = world.prompt_of("Code Analyser Agent")
    assert agent["tools"] == READ and "- Mode: `read`" in agent["system_prompt"]
    assert "pull requests enabled" not in world.prompt_of("Prime Agent")["system_prompt"]
    assert "(read-only for this request)" in world.prompt_of("Prime Agent")["system_prompt"]


def test_the_write_tools_are_bound_only_when_the_user_asked(world):
    run(world, intent=True)
    agent = world.prompt_of("Code Analyser Agent")
    assert agent["tools"] == sorted([*READ, *WRITE]) and "- Mode: `write`" in agent["system_prompt"]
    assert "(pull requests enabled for this request)" in world.prompt_of("Prime Agent")["system_prompt"]


def test_an_attempt_to_write_without_the_users_words_never_reaches_the_server(world):
    run(world, script=[[("request_version_update", {"query": "x"})], "STATUS: none"])
    assert world.called_tools() == []  # the tool is not bound in read mode


def test_a_tool_the_server_adds_later_is_reported_and_never_bound(world):
    modes = describe_topology(client_factory=world.factory)["subagents"]["code_analyser"]["modes"]
    assert modes["read"]["bound"] == READ and modes["read"]["withheld"] == WRITE
    assert modes["read"]["unlisted"] == ["brand_new_analyser_tool"] and modes["write"]["bound"] == sorted([*READ, *WRITE])


def test_only_chat_reaches_the_agent_and_a_missing_server_removes_it(world, monkeypatch):
    assert "code_analyser" not in [edge.callee for edge in PROFILES["rca"].edges]
    assert [spec.name for spec, _ in available_edges("chat", False) if spec.name == "code_analyser"] == ["code_analyser"]
    monkeypatch.delenv("CODE_ANALYSER_MCP_URL")
    assert "code_analyser" not in [spec.name for spec, _ in available_edges("chat", True, True)]


def test_the_agent_modes_follow_the_code_intent_not_the_ticket_intent(world):
    modes = {spec.name: mode for spec, mode in available_edges("chat", True, False)}
    assert modes["azure_devops"] == "write" and modes["code_analyser"] == "read"
    modes = {spec.name: mode for spec, mode in available_edges("chat", False, True)}
    assert modes["azure_devops"] == "read" and modes["code_analyser"] == "write"
    assert AGENTS["code_analyser"].modes == ("read", "write")


def test_the_chat_hints_never_enable_a_pull_request():
    hints = build_routing_hints(ado_available=True)
    assert "ask_code_analyser_agent" not in hints and "request_code_change" not in hints


@pytest.mark.parametrize("text", [
    "update the terraform module example-eks-cert-manager to 4.3.0 in demo",
    "bump the aws provider in the eks repo",
    "Upgrade terraform to 1.10.4 for the platform repo",
    "please update the dependencies of tf-infra-sre-ai-agent via renovate",
    "can you open a pull request for the new limit",
    "open the pull request for INC-20261030-aaaaaaaa",
])
def test_asking_for_a_dependency_update_counts_as_asking_for_a_change(text):
    assert code_change_intent(text)


@pytest.mark.parametrize("text", [
    "which terraform modules are pinned in eks?",
    "show the renovate pull requests",
    "what is the latest aws provider version",
    "how is Renovate set up, and what are its open pull requests for tf-infra-sre-ai-agent?",
    "list all open PRs of the product repository",
    "how many open pull requests does the analyser have",
])
def test_asking_about_versions_or_renovate_does_not(text):
    assert not code_change_intent(text)


def test_in_the_service_an_update_request_is_declined_and_a_lookup_reaches_the_agent_read_only(app_on, world):
    with TestClient(app_on.app) as client:
        declined = client.post("/agent/ask", json={"session_id": "code-1", "question": "Update the terraform module example-eks-cert-manager to 4.3.0 in demo"})
        assert declined.status_code == 200 and declined.json()["answer"] == app_on.sre_agents.WRITE_DECLINED
        assert world.log == [] and world.called_tools() == []

        world.scripts = {
            "Prime Agent": [[("ask_code_analyser_agent", {"task": "which repository is the monitoring namespace deployed from?"})], "demo."],
            "Code Analyser Agent": [[("resolve_app", {"namespace": "monitoring"})], "STATUS: ok\neks-infra -> demo"],
        }
        lookup = client.post("/agent/ask", json={"session_id": "code-2", "question": "Which repository is the monitoring namespace deployed from?"})
    assert lookup.status_code == 200 and lookup.json()["answer"] == "demo."
    prime = world.prompt_of("Prime Agent")
    assert "request_code_change" not in prime["tools"] and "ask_code_analyser_agent" in prime["tools"]
    assert world.prompt_of("Code Analyser Agent")["tools"] == READ
    assert world.called_tools() == ["resolve_app"]
