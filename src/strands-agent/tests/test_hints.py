import pytest

from sre_agents.hints import build_routing_hints, is_greeting, suggested_agents, write_intent


@pytest.mark.parametrize(
    "text",
    [
        "create a bug for this incident",
        "Please file a ticket for the OOM in oom-test",
        "raise a PBI for the crashloop",
        "open a new bug about importer",
        "update ticket 43958 with the root cause",
        "close the work item 1234",
        "add a comment to bug 99",
        "reopen bug 12",
    ],
)
def test_explicit_ticket_write_requests_are_detected(text):
    assert write_intent(text)


@pytest.mark.parametrize(
    "text",
    [
        "list open bugs",
        "show me all open tickets for the sprint",
        "open all bugs assigned to me",
        "what is the status of ticket 43958",
        "who created this work item",
        "why is importer crash looping",
        "restart the pod",
        "",
    ],
)
def test_reads_and_unrelated_text_do_not_enable_ticket_writes(text):
    assert not write_intent(text)


def test_greetings():
    assert is_greeting("hi")
    assert is_greeting("Who are you?")
    assert not is_greeting("hi, why is the pod failing")


def test_suggested_agents_follow_the_reason_signature():
    assert suggested_agents("Pod a/b is failing reasons=['OOMKilled']", {"reasons": ["OOMKilled"]}) == ["kubernetes", "prometheus"]
    assert suggested_agents("x", {"reasons": ["ImagePullBackOff"]}) == ["kubernetes"]
    assert suggested_agents("x", {"phase": "Pending", "reasons": []}) == ["kubernetes", "prometheus"]
    assert suggested_agents("x", {"log_error_matches": ["boom"], "reasons": ["CrashLoopBackOff"]}) == [
        "kubernetes",
        "prometheus",
        "grafana",
    ]
    assert suggested_agents("something odd", None) == ["kubernetes", "prometheus"]


def test_routing_hints_only_mention_what_applies():
    assert "no agent" in build_routing_hints(greeting=True, ado_available=False)
    hints = build_routing_hints(incident_record_found=True, previous_agents=["grafana"])
    assert "Incident Manager" in hints and "grafana" in hints and "read-only" in hints
    assert "politely decline" in hints
    assert build_routing_hints(ado_available=False) == ""
