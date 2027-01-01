import json

import pytest

from engine.ado import AdoClient, DeliveryError, ado_severity, render_comment, render_description, render_findings


class Transport:
    def __init__(self, *responses):
        self.responses = list(responses)
        self.requests = []

    def __call__(self, method, url, headers, body, timeout):
        self.requests.append((method, url, headers, json.loads(body) if body else None))
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        status, payload = response
        return status, {}, payload if isinstance(payload, bytes) else json.dumps(payload).encode()


def client(*responses):
    transport = Transport(*responses)
    return AdoClient("org", "My Project", "secret-pat", transport=transport), transport


def test_create_bug_sends_json_patch_with_tags_and_severity():
    ado, transport = client((200, {"id": 501, "fields": {"System.State": "New"}}))
    ticket = ado.create_bug(title="t", description="<p>d</p>", tags=["sre-incident", "INC-1"], severity="3 - Medium")
    method, url, headers, ops = transport.requests[0]
    assert method == "POST"
    assert url == "https://dev.azure.com/org/My%20Project/_apis/wit/workitems/$Bug?api-version=7.1"
    assert headers["Content-Type"] == "application/json-patch+json"
    assert headers["Authorization"].startswith("Basic ")
    fields = {op["path"]: op["value"] for op in ops}
    assert fields["/fields/System.Tags"] == "sre-incident; INC-1"
    assert fields["/fields/Microsoft.VSTS.Common.Severity"] == "3 - Medium"
    assert ticket == {"id": "501", "url": "https://dev.azure.com/org/My%20Project/_workitems/edit/501", "state": "New"}


def test_find_by_tag_returns_none_or_the_existing_ticket():
    ado, _ = client((200, {"workItems": []}))
    assert ado.find_by_tag("INC-1") is None
    ado, transport = client((200, {"workItems": [{"id": 7}]}), (200, {"value": [{"id": 7, "fields": {"System.State": "Done"}}]}))
    assert ado.find_by_tag("INC-1")["state"] == "Done"
    assert "[System.Tags] CONTAINS 'INC-1'" in transport.requests[0][3]["query"]


def test_find_by_tag_refuses_unsafe_tags():
    ado, transport = client()
    with pytest.raises(DeliveryError) as exc:
        ado.find_by_tag("x' OR 1=1 --")
    assert not exc.value.retriable and not transport.requests


def test_set_state_updates_state_and_discussion_in_one_call():
    ado, transport = client((200, {}))
    ado.set_state("42", "Done", "<p>c</p>")
    method, url, _, ops = transport.requests[0]
    assert (method, url.split("?")[0].rsplit("/", 1)[1]) == ("PATCH", "42")
    assert {op["path"] for op in ops} == {"/fields/System.State", "/fields/System.History"}


def test_the_resolved_state_carries_the_resolution_and_other_states_do_not():
    transport = Transport((200, {}), (200, {}))
    ado = AdoClient("org", "p", "pat", transport=transport, resolution="Cannot Reproduce")
    ado.set_state("1", "Done", "c")
    ado.set_state("1", "Approved", "c")
    done, reopened = transport.requests[0][3], transport.requests[1][3]
    assert {op["path"]: op["value"] for op in done}["/fields/Microsoft.VSTS.Common.Resolution"] == "Cannot Reproduce"
    assert "/fields/Microsoft.VSTS.Common.Resolution" not in {op["path"] for op in reopened}


def test_get_items_flattens_assignee_and_omits_deleted():
    ado, _ = client((200, {"value": [{"id": 1, "fields": {"System.State": "New", "System.AssignedTo": {"displayName": "Ada"}}}]}))
    assert ado.get_items(["1", "2"]) == {"1": {"state": "New", "title": None, "assignee": "Ada"}}


def test_adding_an_existing_relation_is_not_an_error():
    ado, _ = client((400, {"message": "Relation already exists"}))
    ado.add_related("1", "2")
    ado, _ = client((400, {"message": "boom"}))
    with pytest.raises(DeliveryError):
        ado.add_related("1", "2")


@pytest.mark.parametrize(
    "response, retriable",
    [((401, {}), True), ((403, {}), True), ((429, {}), True), ((503, {}), True), ((400, {}), False), ((404, {}), False)],
)
def test_http_failures_are_classified(response, retriable):
    ado, _ = client(response)
    with pytest.raises(DeliveryError) as exc:
        ado.comment("1", "x")
    assert exc.value.retriable is retriable


def test_timeout_on_a_write_is_uncertain_but_a_read_is_not():
    ado, _ = client(TimeoutError("read timed out"))
    with pytest.raises(DeliveryError) as exc:
        ado.comment("1", "x")
    assert exc.value.uncertain
    ado, _ = client(TimeoutError("read timed out"))
    with pytest.raises(DeliveryError) as exc:
        ado.get_items(["1"])
    assert not exc.value.uncertain


def test_expired_pat_html_response_is_reported_clearly():
    ado, _ = client((203, b"<html>Sign in</html>"))
    with pytest.raises(DeliveryError, match="PAT"):
        ado.get_items(["1"])


def test_severity_mapping():
    assert ado_severity("SEV2") == "2 - High"
    assert ado_severity("SEV9") is None


def test_description_escapes_markup_and_includes_findings_and_relations():
    body = render_description(
        {
            "summary": "<script>alert(1)</script>",
            "namespace": "payments",
            "workload": "api",
            "sev": "SEV3",
            "affected_pods": ["p1"],
            "related_ado_ids": ["99"],
            "findings": {"root_causes": ["memory limit too low"], "recommendations": ["kubectl set resources deploy/api -n payments"], "confidence": "high"},
        }
    )
    assert "<script>" not in body and "&lt;script&gt;" in body
    assert "payments/api" in body and "#99" in body
    assert "memory limit too low" in body and "<pre>kubectl set resources" in body
    assert "hypotheses, not confirmed facts" in body


def test_partial_findings_carry_an_incomplete_banner_and_complete_ones_do_not():
    base = {"root_causes": ["memory limit too low"], "confidence": "low", "gaps": ["Missing evidence - prometheus: stopped by the shared time budget"]}
    partial = render_findings({**base, "investigation_status": "partial", "budget_exhausted": True})
    assert "Investigation incomplete:</b> the time budget ran out" in partial and "Missing evidence - prometheus" in partial
    failed = render_findings({**base, "investigation_status": "partial", "budget_exhausted": False})
    assert "some sources failed" in failed
    assert "Investigation incomplete" not in render_findings({**base, "investigation_status": "complete"})
    assert "Investigation incomplete" not in render_findings(base)  # findings of an older strands-agent


def test_comment_templates():
    assert "still observed after 1h 5m" in render_comment("heartbeat", {"duration_seconds": 3900, "observation_count": 4, "affected_pod_count": 2, "summary": "s"})
    assert "SEV2" in render_comment("severity_changed", {"sev": "SEV2"})
    assert "does not prove a fix" in render_comment("resolved", {"duration_seconds": 60})
    assert "Reopened" in render_comment("reopened", {})
