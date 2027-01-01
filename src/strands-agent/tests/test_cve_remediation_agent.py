import pytest
from fastapi.testclient import TestClient
from test_app_integration import app_on  # noqa: F401  (fixture)

from sre_agents import describe_topology, prime_chat
from sre_agents.registry import AGENTS, PROFILES, available_edges

READ = ["get_application", "get_vulnerability", "latest_image_release", "latest_tool_release", "list_applications", "list_fix_requests", "list_vulnerabilities", "vulnerability_summary"]
ASK = [("ask_cve_remediation_agent", {"task": "which critical CVEs are open?"})]


def run(world, intent=False, script=None):
    world.scripts = {"Prime Agent": [ASK, "done"], "CVE Remediation Agent": script or [[("list_vulnerabilities", {"severity": "critical"})], "STATUS: ok\nCVE-2026-0001"]}
    scope = world.scope("chat")
    scope.code_intent = intent
    scope.write_intent = intent
    assert prime_chat("which critical CVEs are open?", scope=scope) == "done"
    return scope


def test_the_agent_answers_from_the_register_with_read_tools_only(world):
    scope = run(world)
    assert world.called_tools() == ["list_vulnerabilities"] and scope.agents_used == ["prime", "cve_remediation"]
    agent = world.prompt_of("CVE Remediation Agent")
    assert agent["tools"] == READ and "- Mode: `read`" in agent["system_prompt"]


def test_even_a_request_for_a_write_binds_no_write_tool(world):
    # the fake server also offers `request_fix`; the policy lists only reads, so it is withheld and reported, never bound
    run(world, intent=True)
    assert world.prompt_of("CVE Remediation Agent")["tools"] == READ
    modes = describe_topology(client_factory=world.factory)["subagents"]["cve_remediation"]["modes"]
    assert modes["read"]["bound"] == READ and modes["read"]["unlisted"] == ["request_fix"]
    assert AGENTS["cve_remediation"].modes == ("read",) and AGENTS["cve_remediation"].policy.write == ()


def test_a_write_attempt_never_reaches_the_server(world):
    run(world, script=[[("request_fix", {"app": "registry.example.com/team/api", "task": "os:base"})], "STATUS: none"])
    assert world.called_tools() == []


def test_only_chat_reaches_the_agent_and_a_missing_server_removes_it(world, monkeypatch):
    assert "cve_remediation" not in [edge.callee for edge in PROFILES["rca"].edges]
    assert [spec.name for spec, _ in available_edges("chat", False) if spec.name == "cve_remediation"] == ["cve_remediation"]
    monkeypatch.delenv("VULNERABILITY_MCP_URL")
    assert "cve_remediation" not in [spec.name for spec, _ in available_edges("chat", True, True)]


def test_prime_knows_the_agent_is_read_only_and_where_fixes_are_asked_for(world):
    run(world)
    prompt = world.prompt_of("Prime Agent")["system_prompt"]
    assert "`ask_cve_remediation_agent`" in prompt and "CVE Remediation Agent" in prompt
    assert "Vulnerabilities page" in prompt


def test_in_the_service_a_cve_question_reaches_the_agent_and_a_fix_request_is_declined_in_chat(app_on, world):
    with TestClient(app_on.app) as client:
        world.scripts = {
            "Prime Agent": [[("ask_cve_remediation_agent", {"task": "list critical CVEs"})], "CVE-2026-0001 is open."],
            "CVE Remediation Agent": [[("list_vulnerabilities", {"severity": "critical"})], "STATUS: ok\nCVE-2026-0001"],
        }
        answer = client.post("/agent/ask", json={"session_id": "cve-1", "question": "Which critical CVEs are open in the cluster?"})
        assert answer.status_code == 200 and answer.json()["answer"] == "CVE-2026-0001 is open."
        assert world.called_tools() == ["list_vulnerabilities"]
        declined = client.post("/agent/ask", json={"session_id": "cve-2", "question": "Open a pull request that fixes CVE-2026-0001"})
        assert declined.json()["answer"] == app_on.sre_agents.WRITE_DECLINED


PROPOSAL_REQUEST = {
    "fix_id": "FIX-1", "app": "quay.io/kiwigrid/k8s-sidecar", "label": "kiwigrid/k8s-sidecar", "kind": "image", "title": "Update kiwigrid/k8s-sidecar",
    "image": "quay.io/kiwigrid/k8s-sidecar:2.14.1", "image_class": "third_party",
    "change": {"findings": {"root_causes": ["CVE-2026-0001 (CRITICAL): certifi 2024.2 is vulnerable, fixed in 2026.1.4"], "recommendations": ["Requested by anna: stay on major 2"]}},
}


def ask_for_proposal(app_on, world, reply, request=PROPOSAL_REQUEST, check_osv=True):
    from unittest.mock import patch

    calls = [("get_application", {"key": request["app"]})]
    if check_osv:
        calls.append(("lookup_osv", {}))
    world.scripts = {"CVE Remediation Agent": [calls, reply]}
    with patch("sre_agents.osv.lookup", return_value={"status": "not_found"}) as lookup, TestClient(app_on.app) as client:
        response = client.post("/vulnerability-proposals", json=request)
        if lookup.called:
            lookup.assert_called_once_with("CVE-2026-0001")
        return response


def test_the_agent_proposes_in_a_directive_and_the_engine_reads_the_one_line(app_on, world):
    answer = ask_for_proposal(app_on, world, "PROPOSAL: Raise image k8s-sidecar from 2.14.1 to 2.15.2; clears CVE-2026-0001; patch-level risk.")
    assert answer.status_code == 200 and answer.json() == {"status": "proposed", "proposal": "Raise image k8s-sidecar from 2.14.1 to 2.15.2; clears CVE-2026-0001; patch-level risk."}
    agent = world.prompt_of("CVE Remediation Agent")
    assert agent["first_user"].startswith("DIRECTIVE (issued by platform code")
    assert "certifi 2024.2 is vulnerable" in agent["first_user"] and "Requested by anna: stay on major 2" in agent["first_user"] and "<task_data>" in agent["first_user"]
    assert agent["tools"] == sorted([*READ, "lookup_osv"]) and world.called_tools() == ["get_application"]


def test_fix_proposal_rejected_if_agent_skips_osv(app_on, world):
    assert ask_for_proposal(app_on, world, "PROPOSAL: unverified", check_osv=False).status_code == 502


@pytest.mark.parametrize(
    ("reply", "expected"),
    [
        ("Checked.\nNO_PROPOSAL: 2.14.1 is already the newest release", {"status": "none", "detail": "2.14.1 is already the newest release"}),
        ("REMOTE: served from registry.example.com, a private registry", {"status": "remote", "detail": "served from registry.example.com, a private registry"}),
    ],
)
def test_no_proposal_and_remote_are_answers_not_failures(app_on, world, reply, expected):
    answer = ask_for_proposal(app_on, world, reply)
    assert answer.status_code == 200 and answer.json() == expected


@pytest.mark.parametrize("reply", ["I would probably raise it.", "PROPOSAL:   ", "ERROR: required lookup did not complete"])
def test_a_reply_without_a_proposal_line_is_a_bad_gateway_so_the_engine_retries(app_on, world, reply):
    assert ask_for_proposal(app_on, world, reply).status_code == 502


def test_a_proposal_that_was_made_is_not_made_again_for_the_same_fix(app_on, world):
    first = ask_for_proposal(app_on, world, "PROPOSAL: Raise it to 2.15.2")
    again = ask_for_proposal(app_on, world, "PROPOSAL: Raise it to 9.9.9")
    assert first.json() == again.json() == {"status": "proposed", "proposal": "Raise it to 2.15.2"}


@pytest.mark.parametrize("name", ["cve_remediation"])
def test_the_prompt_exists_and_names_its_tools(name):
    from pathlib import Path

    text = (Path(__file__).resolve().parents[1] / "prompts" / f"{name}.md").read_text()
    assert all(f"`{tool}`" in text for tool in READ)


GO_REQUEST = {
    **PROPOSAL_REQUEST, "fix_id": "FIX-GO", "app": "524377979140.dkr.ecr.us-east-1.amazonaws.com/code-analyser", "label": "code-analyser", "kind": "package",
    "title": "Upgrade the Go runtime (stdlib) bundled in code-analyser to 1.26.3", "image": "524377979140.dkr.ecr.us-east-1.amazonaws.com/code-analyser:4.9.1", "image_class": "own",
    "ecosystem": "golang", "provenance": "a Go program bundled in the image (the Go runtime and modules are compiled into it; the register does not name it)",
}


def directives(world):
    return [entry["first_user"] for entry in world.log if entry["agent"] == "CVE Remediation Agent"]


def test_the_directive_says_what_the_vulnerable_package_is_part_of(app_on, world):
    assert ask_for_proposal(app_on, world, "PROPOSAL: Raise the release of the Go program the Dockerfile adds", GO_REQUEST).status_code == 200
    [first] = directives(world)
    assert "provenance of the vulnerable package (golang): a Go program bundled in the image" in first
    assert "second proposal" not in first and "repository evidence" not in first
    ask_for_proposal(app_on, world, "PROPOSAL: Raise it to 2.15.2")
    assert "provenance of the vulnerable package" not in directives(world)[-1]


def test_the_second_proposal_starts_from_the_analysers_evidence_and_is_not_served_from_the_first(app_on, world):
    evidence = "src/code-analyser/Dockerfile:4 ARG TERRAFORM_VERSION=1.9.2 downloads the terraform binary; there is no Go builder"
    first = ask_for_proposal(app_on, world, "PROPOSAL: Move the Go builder to 1.26.3", GO_REQUEST)
    second = ask_for_proposal(
        app_on, world, "PROPOSAL: Raise ARG TERRAFORM_VERSION from 1.9.2 to 1.16.7 (built with Go 1.26.10)",
        {**GO_REQUEST, "evidence": evidence, "first_proposal": "Move the Go builder to 1.26.3", "round": 2},
    )
    assert first.json()["proposal"] == "Move the Go builder to 1.26.3" and second.json()["proposal"].startswith("Raise ARG TERRAFORM_VERSION")
    again = directives(world)[-1]
    assert "This is your second proposal" in again and f"repository evidence from the code analyser: {evidence}" in again
    assert "your first proposal, which the code analyser does not agree with: Move the Go builder to 1.26.3" in again
    assert again.index("<task_data>") < again.index("repository evidence") < again.index("</task_data>")  # the evidence is quoted data, like the rest


def test_a_round_other_than_one_or_two_is_refused(app_on, world):
    assert ask_for_proposal(app_on, world, "PROPOSAL: x", {**GO_REQUEST, "round": 3}).status_code == 422


def test_the_prompt_teaches_bundled_go_programs_and_the_second_proposal():
    from pathlib import Path

    text = (Path(__file__).resolve().parents[1] / "prompts" / "cve_remediation.md").read_text()
    assert "never by a Go builder or a Go base image" in text and "`latest_tool_release`" in text and "`go` is at least the fixed Go version" in text
    assert "repository evidence from the code analyser" in text and "do not repeat the first proposal" in text
