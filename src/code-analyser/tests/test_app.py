from fastapi.testclient import TestClient

from analyser.config import Settings
from analyser.service import Capacity, Unavailable
from app import create_app

BODY = {"incident_id": "inc-1", "evidence_hash": "abcd1234", "namespace": "monitoring", "workload": "x", "failure_family": "oom"}


class FakeService:
    settings = Settings("o", "p", "r", "t")

    def __init__(self, result=None, error=None):
        self.result, self.error, self.seen = result or {"status": "pr_open", "pr_id": 1}, error, []

    def request_change(self, request):
        self.seen.append(request)
        if self.error:
            raise self.error
        return self.result

    def pull_request(self, pr_id, repository=None):
        if self.error:
            raise self.error
        return {"id": pr_id, "status": "merged", **({"repository": repository} if repository else {})}


def client(service):
    return TestClient(create_app(service))


def test_a_change_request_is_answered_with_the_outcome():
    service = FakeService()
    response = client(service).post("/v1/changes", json=BODY)
    assert response.status_code == 200 and response.json() == {"status": "pr_open", "pr_id": 1}
    assert service.seen[0].incident_id == "inc-1"


def test_capacity_and_outages_map_to_retriable_statuses():
    assert client(FakeService(error=Capacity("3 open"))).post("/v1/changes", json=BODY).status_code == 429
    assert client(FakeService(error=Unavailable("ado down"))).post("/v1/changes", json=BODY).status_code == 502
    assert client(FakeService(error=Unavailable("bad", retriable=False))).post("/v1/changes", json=BODY).status_code == 422


def test_malformed_requests_are_refused_before_any_work():
    assert client(FakeService()).post("/v1/changes", json={**BODY, "incident_id": "../etc"}).status_code == 422
    assert client(FakeService()).post("/v1/changes", json={**BODY, "evidence_hash": "XYZ"}).status_code == 422
    assert client(FakeService()).post("/v1/changes", json={**BODY, "ado_id": "4 2"}).status_code == 422


def test_pull_request_status_endpoint():
    assert client(FakeService()).get("/v1/pull-requests/5").json() == {"id": 5, "status": "merged"}


def test_pull_request_status_endpoint_can_name_the_repository_the_pull_request_lives_in():
    assert client(FakeService()).get("/v1/pull-requests/5", params={"repository": "demo-service"}).json()["repository"] == "demo-service"


def test_pull_request_statistics_are_served_for_a_repository():
    class Updates:
        def pull_request_stats(self, repository, pr_id):
            if repository == "down":
                raise Unavailable("ado down")
            return {"id": pr_id, "comments": 3, "changes": {"files": 1, "added": 12, "removed": 4}}

    http = TestClient(create_app(FakeService(), Updates()))
    assert http.get("/v1/pull-requests/9/stats", params={"repository": "demo-service"}).json()["changes"] == {"files": 1, "added": 12, "removed": 4}
    assert http.get("/v1/pull-requests/9/stats").status_code == 422  # the repository is required
    assert http.get("/v1/pull-requests/9/stats", params={"repository": "down"}).status_code == 502


def test_the_newest_release_of_an_image_is_served_and_a_registry_outage_is_retriable():
    class Updates:
        def latest_image(self, image):
            if image.startswith("down"):
                raise Unavailable("registry down")
            return {"status": "newer", "image": "docker.io/grafana/mcp-grafana", "current": "1.3.0", "target": "2.3.0"}

    http = TestClient(create_app(FakeService(), Updates()))
    assert http.get("/v1/latest-image", params={"image": "grafana/mcp-grafana:1.3.0"}).json()["target"] == "2.3.0"
    assert http.get("/v1/latest-image").status_code == 422 and http.get("/v1/latest-image", params={"image": "x"}).status_code == 422
    assert http.get("/v1/latest-image", params={"image": "down.example.io/a/b:1.0.0"}).status_code == 502


def test_the_releases_of_a_downloaded_tool_are_served_and_an_outage_is_retriable():
    class Updates:
        def latest_tool_release(self, name, current=""):
            if name == "down":
                raise Unavailable("releases down")
            return {"status": "newer", "tool": name, "current": current, "newest": "1.17.2", "releases": [{"version": "1.17.2", "go": "1.26.10"}]}

    http = TestClient(create_app(FakeService(), Updates()))
    answer = http.get("/v1/latest-tool-release", params={"name": "terraform", "current": "1.9.2"}).json()
    assert answer["newest"] == "1.17.2" and answer["current"] == "1.9.2" and answer["releases"][0]["go"] == "1.26.10"
    assert http.get("/v1/latest-tool-release").status_code == 422 and http.get("/v1/latest-tool-release", params={"name": "x"}).status_code == 422
    assert http.get("/v1/latest-tool-release", params={"name": "down"}).status_code == 502


def test_unconfigured_service_refuses_work_but_stays_alive(monkeypatch):
    for name in ("ADO_ORG", "ADO_PROJECT", "ADO_REPO", "ADO_PAT"):
        monkeypatch.delenv(name, raising=False)
    with TestClient(create_app()) as c:
        assert c.get("/healthz").status_code == 200
        assert c.get("/readyz").status_code == 503
        assert c.post("/v1/changes", json=BODY).status_code == 503


def test_aws_region_default_and_override(monkeypatch):
    monkeypatch.delenv("AWS_REGION", raising=False)
    assert Settings.from_env().region == "us-east-1"
    monkeypatch.setenv("AWS_REGION", "us-west-2")
    assert Settings.from_env().region == "us-west-2"
