import io
import json
import urllib.error

import pytest
from fastapi.testclient import TestClient
from test_app_integration import _oidc_header, load_app

from sre_agents.runbooks import RunbookError, RunbookGateway

ANNA = _oidc_header({"email": "anna@example.com"})
BEN = _oidc_header({"email": "ben@example.com"})
UI = {"x-requested-with": "ask-ai-ui"}
DOC = {"name": "oom-mock", "match": {"failure_families": ["oom"], "namespaces": ["oom-*"]}}


class Engine:
    """Records what the gateway sends and answers from a queue (a dict is the JSON body, an int an HTTP error)."""

    def __init__(self, *answers):
        self.answers, self.sent = list(answers), []

    def __call__(self, method, url, body, headers, timeout):
        self.sent.append((method, url, body, headers))
        answer = self.answers.pop(0) if self.answers else {}
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, tuple):
            code, detail = answer
            raise urllib.error.HTTPError(url, code, "x", {}, io.BytesIO(json.dumps({"detail": detail}).encode()))
        return answer


def gateway(engine, editors=("anna@example.com",), token="tok"):
    return RunbookGateway("http://engine.test:8080/", token, list(editors), send=engine)


@pytest.fixture
def app_runbooks(world, monkeypatch, tmp_path):
    yield from load_app(monkeypatch, tmp_path, multi_agent=True)


# ------------------------------------------------------------------ who may write
def test_only_signed_in_people_on_the_list_may_write_and_only_with_a_token():
    engine = Engine()
    assert gateway(engine).can_edit("anna@example.com") and gateway(engine).can_edit("ANNA@example.com")
    assert not gateway(engine).can_edit("ben@example.com")
    assert not gateway(engine).can_edit("anonymous") and not gateway(engine).can_edit("")
    assert not gateway(engine, token="").can_edit("anna@example.com")
    assert gateway(engine, editors=()).can_edit("ben@example.com")  # an empty list means every signed-in person
    assert not gateway(engine, editors=()).can_edit("anonymous")


# ------------------------------------------------------------------ the gateway
def test_reads_carry_no_credentials_and_writes_carry_the_token_and_the_actor():
    engine = Engine({"runbooks": []}, {"name": "x", "version": 1}, {"deleted": "x"})
    gw = gateway(engine)
    gw.list()
    gw.save("oom-mock", DOC, "anna@example.com")
    gw.delete("oom-mock", "anna@example.com", 4)
    (m1, u1, _, h1), (m2, u2, b2, h2), (m3, u3, _, h3) = engine.sent
    assert (m1, u1) == ("GET", "http://engine.test:8080/v1/runbooks") and "Authorization" not in h1
    assert (m2, u2, b2) == ("PUT", "http://engine.test:8080/v1/runbooks/oom-mock", DOC)
    assert h2["Authorization"] == "Bearer tok" and h2["X-Actor"] == "anna@example.com"
    assert (m3, u3) == ("DELETE", "http://engine.test:8080/v1/runbooks/oom-mock?expected_version=4") and h3["X-Actor"] == "anna@example.com"


@pytest.mark.parametrize(
    "answer, status, fragment",
    [
        ((422, {"message": "the runbook is not valid", "problems": ["max_files may be at most 5"]}), 422, "problems"),
        ((409, "runbook x is at version 2, not 1"), 409, "version 2"),
        ((403, "disabled"), 503, "not enabled"),
        ((401, "bad token"), 502, "rejected"),
        (urllib.error.URLError("refused"), 502, "unreachable"),
    ],
)
def test_the_engines_answers_reach_the_person_as_they_are_except_credential_problems(answer, status, fragment):
    with pytest.raises(RunbookError) as caught:
        gateway(Engine(answer)).save("x", DOC, "anna@example.com")
    assert caught.value.status == status and fragment in str(caught.value.detail)


# ------------------------------------------------------------------ the routes
def test_the_list_says_whether_the_caller_may_edit(app_runbooks):
    app_runbooks.runbook_gateway = gateway(Engine({"runbooks": [{"name": "a"}], "limits": {}}, {"runbooks": []}, {"runbooks": []}))
    with TestClient(app_runbooks.app) as client:
        assert client.get("/runbooks", headers=ANNA).json() == {"runbooks": [{"name": "a"}], "limits": {}, "can_edit": True}
        assert client.get("/runbooks", headers=BEN).json()["can_edit"] is False
        assert client.get("/runbooks").json()["can_edit"] is False


def test_the_ui_context_announces_runbooks_and_edit_rights(app_runbooks):
    app_runbooks.runbook_gateway = gateway(Engine())
    with TestClient(app_runbooks.app) as client:
        assert client.get("/ui/context", headers=ANNA).json()["runbooks"] == {"available": True, "can_edit": True}
        assert client.get("/ui/context", headers=BEN).json()["runbooks"] == {"available": True, "can_edit": False}
    app_runbooks.runbook_gateway = None
    with TestClient(app_runbooks.app) as client:
        assert client.get("/ui/context", headers=ANNA).json()["runbooks"] == {"available": False, "can_edit": False}
        assert client.get("/runbooks").status_code == 503


def test_a_save_reaches_the_engine_with_the_callers_address_as_the_actor(app_runbooks):
    engine = Engine({"name": "oom-mock", "version": 1, "mode": "dry_run", "mode_forced": True})
    app_runbooks.runbook_gateway = gateway(engine)
    with TestClient(app_runbooks.app) as client:
        res = client.put("/runbooks/oom-mock", json=DOC, headers={**ANNA, **UI})
    assert res.status_code == 200 and res.json()["version"] == 1
    [(method, url, body, headers)] = engine.sent
    assert (method, body) == ("PUT", DOC) and headers["X-Actor"] == "anna@example.com" and headers["Authorization"] == "Bearer tok"


def test_writes_are_refused_for_other_sites_anonymous_callers_and_people_not_on_the_list(app_runbooks):
    engine = Engine()
    app_runbooks.runbook_gateway = gateway(engine)
    with TestClient(app_runbooks.app) as client:
        assert client.put("/runbooks/oom-mock", json=DOC, headers=ANNA).status_code == 403  # no x-requested-with: a forged cross-site post
        assert client.put("/runbooks/oom-mock", json=DOC, headers=UI).status_code == 403  # anonymous
        assert client.put("/runbooks/oom-mock", json=DOC, headers={**BEN, **UI}).status_code == 403  # not an editor
        assert client.delete("/runbooks/oom-mock", headers=BEN | UI).status_code == 403
        assert client.put("/runbooks/Bad Name", json=DOC, headers={**ANNA, **UI}).status_code == 422
    assert engine.sent == []


def test_delete_forwards_the_expected_version_and_an_engine_conflict_is_a_conflict(app_runbooks):
    engine = Engine({"deleted": "oom-mock"}, (409, "runbook oom-mock is at version 3, not 1"))
    app_runbooks.runbook_gateway = gateway(engine)
    with TestClient(app_runbooks.app) as client:
        assert client.delete("/runbooks/oom-mock", params={"expected_version": 3}, headers={**ANNA, **UI}).json() == {"deleted": "oom-mock"}
        stale = client.delete("/runbooks/oom-mock", params={"expected_version": 1}, headers={**ANNA, **UI})
    assert engine.sent[0][1].endswith("/v1/runbooks/oom-mock?expected_version=3")
    assert stale.status_code == 409 and "version 3" in stale.json()["detail"]


def test_validation_and_history_are_open_to_every_signed_in_reader(app_runbooks):
    engine = Engine({"valid": False, "problems": ["max_files may be at most 5"]}, [{"version": 1, "action": "create"}])
    app_runbooks.runbook_gateway = gateway(engine)
    with TestClient(app_runbooks.app) as client:
        assert client.post("/runbooks/validate", json=DOC, headers=BEN).json()["valid"] is False
        assert client.get("/runbooks/oom-mock/history", headers=BEN).json()[0]["action"] == "create"
        assert client.get("/runbooks/Bad Name/history").status_code == 422
    assert all("Authorization" not in h for _, _, _, h in engine.sent)


def test_renovate_run_is_relayed_to_the_analyser_for_editors_only(app_runbooks, monkeypatch):
    app_runbooks.runbook_gateway = gateway(Engine())
    monkeypatch.setenv("CODE_ANALYSER_MCP_URL", "http://analyser.test:8080/mcp/sse")
    sent = []

    class Reply(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def urlopen(req, timeout):
        sent.append((req.full_url, json.loads(req.data)))
        return Reply(json.dumps({"status": "started", "job": "renovate-manual-1"}).encode())

    monkeypatch.setattr(app_runbooks.urllib.request, "urlopen", urlopen)
    with TestClient(app_runbooks.app) as client:
        assert client.post("/renovate/run", headers=ANNA).status_code == 403  # not made by the page
        assert client.post("/renovate/run", headers={**BEN, **UI}).status_code == 403  # not an editor
        assert sent == []
        res = client.post("/renovate/run", headers={**ANNA, **UI})
    assert res.json()["status"] == "started"
    assert sent[0][0] == "http://analyser.test:8080/v1/renovate/run" and sent[0][1]["requested_by"] == "anna@example.com"
