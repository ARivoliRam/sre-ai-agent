import pytest
from fastapi.testclient import TestClient
from test_app_integration import load_app

from sre_agents.vulnerabilities import VulnerabilityDirectory

ROW = {
    "cve_id": "CVE-2026-0001", "severity": "critical", "cvss": 9.8, "fixable": True, "images_total": 2,
    "ticket": {"state": "ticketed", "ado_id": "777"},
}
APP = {
    "key": "registry.example.com/team/payment-api", "label": "team/payment-api", "owner": "Payments Team", "severity": "critical",
    "ticket": {"state": "ticketed", "ado_id": "4501"},
    "tasks": [{"key": "os:base", "title": "Upgrade the base image", "cves_total": 5, "ado_id": "4502", "fixes": []}],
}


@pytest.fixture
def app_engine(world, monkeypatch, tmp_path):
    yield from load_app(monkeypatch, tmp_path, multi_agent=True)


def test_the_page_is_offered_only_when_the_engine_has_vulnerability_management_on(app_engine):
    with TestClient(app_engine.app) as client:
        assert client.get("/ui/context").json()["vulnerabilities"] == {"available": False, "can_act": False}
        app_engine.fake_engine.vulnerabilities = []
        app_engine.vulnerability_directory = VulnerabilityDirectory("http://engine.test:8080", fetch=app_engine.fake_engine.fetch, availability_ttl=0)
        assert client.get("/ui/context").json()["vulnerabilities"] == {"available": True, "can_act": False}


def test_the_availability_answer_is_cached_so_a_page_load_does_not_hit_the_engine_every_time():
    calls, now = [], [0.0]

    def fetch(url, timeout):
        calls.append(url)
        return {"enabled": True}

    directory = VulnerabilityDirectory("http://engine", fetch=fetch, clock=lambda: now[0], availability_ttl=30)
    assert directory.available() and directory.available() and len(calls) == 1
    now[0] = 31.0
    assert directory.available() and len(calls) == 2


def test_an_unreachable_engine_means_the_page_is_simply_not_offered():
    def fetch(url, timeout):
        raise OSError("connection refused")

    assert VulnerabilityDirectory("http://engine", fetch=fetch).available() is False


def test_the_register_is_served_through_to_the_page(app_engine):
    app_engine.fake_engine.vulnerabilities = [ROW]
    with TestClient(app_engine.app) as client:
        assert client.get("/vulnerabilities/summary").json()["cves_by_severity"] == {"critical": 1}
        body = client.get("/vulnerabilities", params={"severity": "critical", "fixable": "true", "q": "ssl", "limit": 5}).json()
        assert body["total"] == 1 and body["vulnerabilities"][0]["ticket"]["ado_id"] == "777"
        assert client.get("/vulnerabilities/CVE-2026-0001").json()["images_total"] == 2
    asked = app_engine.fake_engine.vulnerability_queries[-1]
    assert asked["severity"] == ["critical"] and asked["fixable"] == ["True"] and asked["q"] == ["ssl"] and asked["limit"] == ["5"]
    assert "status" not in asked  # filters the page did not set are not sent


def test_what_the_register_cannot_serve_is_said_plainly(app_engine):
    app_engine.fake_engine.vulnerabilities = [ROW]
    with TestClient(app_engine.app) as client:
        assert client.get("/vulnerabilities/CVE-2026-9999").status_code == 404
        assert client.get("/vulnerabilities/not%20valid").status_code == 422
        assert client.get("/vulnerabilities", params={"severity": "urgent"}).status_code == 422
        assert client.get("/vulnerabilities", params={"limit": 1000}).status_code == 422
        app_engine.fake_engine.down = True
        assert client.get("/vulnerabilities/summary").status_code == 502
        assert client.get("/vulnerabilities").status_code == 502


def directory(app, editors=()):
    app.vulnerability_directory = VulnerabilityDirectory(
        "http://engine.test:8080", fetch=app.fake_engine.fetch, post=app.fake_engine.post, editors=list(editors), availability_ttl=0
    )


def test_the_trivy_report_and_the_fix_requests_are_served_through_to_the_page(app_engine):
    app_engine.fake_engine.vulnerabilities = []
    app_engine.fake_engine.images = [{"ref": "img-a", "class": "own", "counts": {"critical": 1}}]
    app_engine.fake_engine.fix_requests = [{"id": "FIX-1", "app": APP["key"], "task": "os:base", "status": "pr_open", "pr_url": "https://dev.azure.com/o/p/_git/r/pullrequest/7"}]
    with TestClient(app_engine.app) as client:
        assert client.get("/vulnerabilities/images").json()[0]["counts"] == {"critical": 1}
        body = client.get("/vulnerabilities/fix-requests", params={"app": APP["key"], "task": "os:base", "status": "pr_open"}).json()
        assert body["fix_requests"][0]["id"] == "FIX-1" and body["budget"]["remaining"] == 3
    asked = app_engine.fake_engine.vulnerability_queries[-1]
    assert asked["app"] == [APP["key"]] and asked["task"] == ["os:base"] and asked["status"] == ["pr_open"] and asked["limit"] == ["100"]


def test_the_applications_with_their_ticket_and_tasks_are_served_through_to_the_page(app_engine):
    app_engine.fake_engine.vulnerabilities = []
    app_engine.fake_engine.apps = [APP]
    with TestClient(app_engine.app) as client:
        body = client.get("/vulnerabilities/apps", params={"severity": "critical", "q": "payment", "cves": "false"}).json()
        assert body["total"] == 1 and body["applications"][0]["owner"] == "Payments Team" and body["applications"][0]["tasks"][0]["ado_id"] == "4502"
        asked = app_engine.fake_engine.vulnerability_queries[-1]
        assert asked["severity"] == ["critical"] and asked["q"] == ["payment"] and asked["cves"] == ["false"] and "status" not in asked
        assert client.get("/vulnerabilities/apps/detail", params={"key": APP["key"]}).json()["ticket"]["ado_id"] == "4501"
        assert client.get("/vulnerabilities/apps/detail", params={"key": "registry.example.com/team/other"}).status_code == 404
        assert client.get("/vulnerabilities/apps/detail", params={"key": "not valid"}).status_code == 422
        assert client.get("/vulnerabilities/apps", params={"severity": "urgent"}).status_code == 422
        app_engine.fake_engine.down = True
        assert client.get("/vulnerabilities/apps").status_code == 502


def test_only_a_signed_in_editor_may_ask_for_a_fix_and_only_from_the_page(app_engine):
    from test_app_integration import _oidc_header

    app_engine.fake_engine.vulnerabilities, app_engine.fake_engine.fixes_enabled = [], True
    directory(app_engine, editors=["anna@example.com"])
    page = {"x-requested-with": "ask-ai-ui"}
    anna = _oidc_header({"email": "anna@example.com"})
    ask = {"app": APP["key"], "task": "os:base", "image": "img-a", "instruction": "keep python 3.12"}
    with TestClient(app_engine.app) as client:
        assert client.get("/ui/context", headers=anna).json()["vulnerabilities"] == {"available": True, "can_act": True}
        assert client.get("/ui/context", headers=_oidc_header({"email": "ben@example.com"})).json()["vulnerabilities"]["can_act"] is False
        assert client.get("/ui/context").json()["vulnerabilities"]["can_act"] is False  # not signed in
        url = "/vulnerabilities/fix-requests"
        assert client.post(url, headers=anna, json=ask).status_code == 403  # no custom header: a page on another site cannot forge it
        assert client.post(url, headers={**page, **_oidc_header({"email": "ben@example.com"})}, json=ask).status_code == 403
        assert client.post(url, headers=page, json=ask).status_code == 403
        assert client.post(url, headers={**page, **anna}, json={**ask, "app": "bad id"}).status_code == 422
        assert client.post(url, headers={**page, **anna}, json={**ask, "task": "nope"}).status_code == 422
        assert client.post(url, headers={**page, **anna}, json={"app": APP["key"]}).status_code == 422
        assert app_engine.fake_engine.fix_posts == []
        done = client.post(url, headers={**page, **anna}, json=ask)
    assert done.status_code == 200 and done.json()["requests"][0]["fix_id"] == "FIX-1"
    assert app_engine.fake_engine.fix_posts == [{**ask, "requested_by": "anna@example.com"}]


def test_what_the_engine_refuses_reaches_the_person_as_it_is(app_engine):
    from test_app_integration import _oidc_header

    app_engine.fake_engine.vulnerabilities, app_engine.fake_engine.fixes_enabled = [], True
    directory(app_engine)
    headers = {"x-requested-with": "ask-ai-ui", **_oidc_header({"email": "anna@example.com"})}
    ask = {"app": APP["key"], "task": "os:base"}
    with TestClient(app_engine.app) as client:
        app_engine.fake_engine.fix_error = (409, "a fix is only requested for an application that has a ticket")
        refused = client.post("/vulnerabilities/fix-requests", headers=headers, json=ask)
        assert (refused.status_code, refused.json()["detail"]) == (409, "a fix is only requested for an application that has a ticket")
        app_engine.fake_engine.fix_error = (500, "boom")
        assert client.post("/vulnerabilities/fix-requests", headers=headers, json=ask).status_code == 502
        app_engine.fake_engine.fix_error, app_engine.fake_engine.down = None, True
        assert client.post("/vulnerabilities/fix-requests", headers=headers, json=ask).status_code == 502
