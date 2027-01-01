import json
import re
from dataclasses import replace
from datetime import datetime, timezone

import pytest
from conftest import ROOT, FakeClock
from fastapi.testclient import TestClient

from app import create_app
from engine.bus import InlineBus
from engine.config import Settings
from engine.core import Engine
from engine.model import RunbookConflict
from engine.policy import Policy
from engine.runbooks import RunbookInvalid, normalize_runbook
from engine.store import MemoryStore

SETTINGS = Settings(
    mode="shadow", cluster="eks-demo", environment="staging", policy_path="", migrations_path="", db_conninfo="",
    pool_max=1, queue_url="", aws_region="us-east-1", sqs_wait_seconds=0, eval_batch=10, signal_retention_days=14,
)
TOKEN = "s3cret-token"
AUTH = {"Authorization": f"Bearer {TOKEN}", "X-Actor": "sre@example.com"}
AT = datetime(2026, 10, 29, 9, 0, tzinfo=timezone.utc)


def doc(**over):
    base = {
        "name": "oom-mock",
        "description": "A mock workload is OOMKilled.",
        "match": {"failure_families": ["OOM"], "namespaces": ["oom-*"]},
        "paths": {"allow": ["eks/files/oom-test/**"]},
        "max_files": 1,
        "max_changed_lines": 1,
        "quantity": {"resource": "memory", "key_patterns": ["memory"], "max_factor": 2, "absolute_max": "1Gi"},
        "instructions": "Raise only the memory limit of the failing mock workload, by about half.",
    }
    base.update(over)
    return base


# ------------------------------------------------------------------ the document
def test_a_good_document_is_normalised_with_defaults():
    out = normalize_runbook(doc())
    assert out["match"] == {"failure_families": ["oom"], "namespaces": ["oom-*"], "workloads": ["*"]}
    assert out["paths"] == {"allow": ["eks/files/oom-test/**"], "deny": []}
    assert (out["enabled"], out["mode"]) == (True, "dry_run")
    assert out["quantity"] == {"resource": "memory", "key_patterns": ["memory"], "max_factor": 2.0, "absolute_max": "1Gi"}
    assert normalize_runbook(out) == out


def test_the_seeded_runbook_passes_its_own_gate():
    sql = (ROOT / "migrations" / "005_runbook.sql").read_text()
    seeded = json.loads(re.search(r"\$spec\$(.*?)\$spec\$", sql, re.S).group(1))
    assert normalize_runbook(seeded) == seeded


def without_quantity(**over):
    body = doc(**over)
    del body["quantity"]
    return body


def test_exactly_one_kind_of_change_is_required():
    for body in (without_quantity(), doc(edit={})):
        with pytest.raises(RunbookInvalid) as caught:
            normalize_runbook(body)
        assert any("exactly one of quantity, number or edit" in p for p in caught.value.problems)


def test_a_runbook_does_not_need_a_quantity():
    number = normalize_runbook(without_quantity(number={"key_patterns": ["Replicas"], "direction": "increase", "max": 5.0}))
    assert number["number"] == {"key_patterns": ["Replicas"], "direction": "increase", "max": 5} and "quantity" not in number
    edit = normalize_runbook(without_quantity(edit={}, max_files=3, max_changed_lines=10))
    assert edit["edit"] == {"line_changes": "replace"} and "quantity" not in edit and "number" not in edit
    for out in (number, edit):
        assert normalize_runbook(out) == out


@pytest.mark.parametrize(
    "number, fragment",
    [
        ({"key_patterns": ["replicas"]}, "number.max is required"),
        ({"key_patterns": ["replicas"], "direction": "decrease", "max": 5}, "number.min is required"),
        ({"key_patterns": ["replicas"], "direction": "either", "max": 5}, "number.min is required"),
        ({"key_patterns": ["replicas"], "direction": "sideways", "max": 5}, "number.direction"),
        ({"key_patterns": ["replicas"], "direction": "either", "min": 9, "max": 5}, "min is above"),
        ({"key_patterns": [], "max": 5}, "number.key_patterns is required"),
        ({"key_patterns": ["replicas"], "max": "lots"}, "number.max must be a number"),
        ({"key_patterns": ["replicas"], "max": 1e15}, "number.max must be a number"),
    ],
)
def test_a_number_runbook_must_be_bounded_in_the_direction_it_allows(number, fragment):
    with pytest.raises(RunbookInvalid) as caught:
        normalize_runbook(without_quantity(number=number))
    assert any(fragment in p for p in caught.value.problems), caught.value.problems


def test_an_edit_runbook_has_a_tighter_budget_and_a_known_line_policy():
    with pytest.raises(RunbookInvalid) as caught:
        normalize_runbook(without_quantity(edit={"line_changes": "everything"}, max_files=4, max_changed_lines=11))
    problems = caught.value.problems
    assert any("max_files may be at most 3" in p for p in problems) and any("max_changed_lines may be at most 10" in p for p in problems)
    assert any("edit.line_changes" in p for p in problems)
    assert normalize_runbook(doc(max_files=5, max_changed_lines=20))["max_files"] == 5  # a bounded kind keeps the wider budget


@pytest.mark.parametrize(
    "over, fragment",
    [
        ({"name": "Bad Name"}, "name must be"),
        ({"match": {"failure_families": [], "namespaces": ["a"]}}, "match.failure_families is required"),
        ({"match": {"failure_families": ["oom"], "namespaces": []}}, "match.namespaces is required"),
        ({"match": {"failure_families": ["oom"], "namespaces": ["*"]}}, "bare wildcard"),
        ({"match": {"failure_families": ["oom"], "namespaces": ["a b"]}}, "not allowed here"),
        ({"paths": {"allow": []}}, "paths.allow is required"),
        ({"paths": {"allow": ["**"]}}, "must start with a folder"),
        ({"paths": {"allow": ["*.tf"]}}, "must start with a folder"),
        ({"paths": {"allow": ["/etc/**"]}}, "relative"),
        ({"paths": {"allow": ["eks/../x"]}}, "relative"),
        ({"paths": {"allow": [".pipeline/**"]}}, "never writable"),
        ({"paths": {"allow": [".github/workflows/x.yml"]}}, "never writable"),
        ({"max_files": 0}, "max_files must be a positive"),
        ({"max_files": 6}, "max_files may be at most 5"),
        ({"max_changed_lines": 21}, "max_changed_lines may be at most 20"),
        ({"quantity": {"resource": "disk", "key_patterns": ["m"], "max_factor": 2, "absolute_max": "1Gi"}}, "quantity.resource"),
        ({"quantity": {"resource": "memory", "key_patterns": ["memory"], "max_factor": 1, "absolute_max": "1Gi"}}, "above 1"),
        ({"quantity": {"resource": "memory", "key_patterns": ["memory"], "max_factor": 5, "absolute_max": "1Gi"}}, "at most 4"),
        ({"quantity": {"resource": "memory", "key_patterns": ["memory"], "max_factor": 2, "absolute_max": "lots"}}, "not a valid memory quantity"),
        ({"quantity": {"resource": "memory", "key_patterns": ["memory"], "max_factor": 2, "absolute_max": "128Gi"}}, "at most 64Gi"),
        ({"quantity": {"resource": "cpu", "key_patterns": ["cpu"], "max_factor": 2, "absolute_max": "128"}}, "at most 64"),
        ({"quantity": {"resource": "memory", "key_patterns": [], "max_factor": 2, "absolute_max": "1Gi"}}, "key_patterns is required"),
        ({"instructions": "too short"}, "instructions must be"),
        ({"instructions": "x" * 4001}, "instructions must be"),
        ({"mode": "merge"}, "mode must be"),
        ({"enabled": "yes"}, "enabled must be"),
        ({"description": "d" * 401}, "description must be"),
    ],
)
def test_a_document_outside_the_limits_is_refused(over, fragment):
    with pytest.raises(RunbookInvalid) as caught:
        normalize_runbook(doc(**over))
    assert any(fragment in p for p in caught.value.problems), caught.value.problems


def test_every_problem_is_reported_at_once():
    with pytest.raises(RunbookInvalid) as caught:
        normalize_runbook(doc(name="", max_files=0, instructions=""))
    assert len(caught.value.problems) == 3


def test_cpu_runbooks_are_supported():
    out = normalize_runbook(doc(quantity={"resource": "cpu", "key_patterns": ["cpu"], "max_factor": 2, "absolute_max": "500m"}))
    assert out["quantity"]["absolute_max"] == "500m"


def test_environment_placeholder_is_allowed_in_paths():
    assert normalize_runbook(doc(paths={"allow": ["eks/env/{environment}/vars.tfvars"]}))["paths"]["allow"] == ["eks/env/{environment}/vars.tfvars"]


# ------------------------------------------------------------------ the store (memory and postgres)
def test_save_creates_updates_and_logs_every_version(store):
    spec = normalize_runbook(doc())
    created = store.save_runbook(spec, "a@x", None, AT)
    assert (created["version"], created["created_by"]) == (1, "a@x")
    changed = store.save_runbook({**spec, "max_files": 2}, "b@x", 1, AT)
    assert (changed["version"], changed["updated_by"], changed["created_by"]) == (2, "b@x", "a@x")
    assert store.get_runbook(spec["name"])["spec"]["max_files"] == 2
    history = store.runbook_history(spec["name"])
    assert [(h["version"], h["action"], h["actor"]) for h in history] == [(2, "update", "b@x"), (1, "create", "a@x")]
    store.delete_runbook(spec["name"], "a@x", AT)


def test_a_stale_edit_and_a_duplicate_create_are_refused(store):
    spec = normalize_runbook(doc(name="stale-edit"))
    store.save_runbook(spec, "a@x", 0, AT)
    with pytest.raises(RunbookConflict):
        store.save_runbook(spec, "a@x", 0, AT)
    store.save_runbook(spec, "a@x", 1, AT)
    with pytest.raises(RunbookConflict):
        store.save_runbook(spec, "b@x", 1, AT)
    with pytest.raises(RunbookConflict):
        store.save_runbook({**spec, "name": "missing"}, "b@x", 3, AT)
    store.delete_runbook("stale-edit", "a@x", AT)


def test_delete_removes_the_runbook_but_keeps_its_history(store):
    spec = normalize_runbook(doc(name="to-delete"))
    store.save_runbook(spec, "a@x", None, AT)
    with pytest.raises(RunbookConflict):
        store.delete_runbook("to-delete", "a@x", AT, expected_version=9)
    assert store.delete_runbook("to-delete", "a@x", AT) is True
    assert store.get_runbook("to-delete") is None and store.delete_runbook("to-delete", "a@x", AT) is False
    assert [h["action"] for h in store.runbook_history("to-delete")] == ["delete", "create"]
    assert "to-delete" not in [r["name"] for r in store.list_runbooks()]


# ------------------------------------------------------------------ the API
@pytest.fixture
def api():
    clock = FakeClock()
    engine = Engine(MemoryStore(), Policy.load(str(ROOT / "policy" / "default.yaml")), mode="shadow", clock=clock)
    settings = replace(SETTINGS, runbook_write_token=TOKEN)
    return TestClient(create_app(engine, InlineBus(engine), settings))


def test_the_list_carries_limits_and_what_the_engine_asks_for(api):
    body = api.get("/v1/runbooks").json()
    assert body["runbooks"] == [] and body["writable"] is True
    assert body["limits"]["max_files"] == 5 and body["limits"]["edit_max_files"] == 3
    assert body["limits"]["change_types"] == ["quantity", "number", "edit"] and body["engine_policy"]["failure_families"] == ["*"]


def test_the_list_says_whether_the_code_analyser_is_configured(api):
    assert api.get("/v1/runbooks").json()["code_analyser_configured"] is False
    engine = Engine(MemoryStore(), Policy.load(str(ROOT / "policy" / "default.yaml")), mode="shadow", clock=FakeClock())
    with_analyser = TestClient(create_app(engine, InlineBus(engine), replace(SETTINGS, code_analyser_url="http://code-analyser:8080")))
    assert with_analyser.get("/v1/runbooks").json()["code_analyser_configured"] is True


def test_writes_are_refused_without_the_token_actor_or_a_configured_token(api):
    assert api.put("/v1/runbooks/x", json=doc(name="x")).status_code == 401
    assert api.put("/v1/runbooks/x", json=doc(name="x"), headers={"Authorization": "Bearer nope", "X-Actor": "a"}).status_code == 401
    assert api.put("/v1/runbooks/x", json=doc(name="x"), headers={"Authorization": f"Bearer {TOKEN}"}).status_code == 400
    assert api.delete("/v1/runbooks/x").status_code == 401
    clock = FakeClock()
    engine = Engine(MemoryStore(), Policy.load(str(ROOT / "policy" / "default.yaml")), mode="shadow", clock=clock)
    read_only = TestClient(create_app(engine, InlineBus(engine), SETTINGS))
    assert read_only.put("/v1/runbooks/x", json=doc(name="x"), headers=AUTH).status_code == 403
    assert read_only.get("/v1/runbooks").json()["writable"] is False


def test_a_new_runbook_always_starts_in_dry_run(api):
    res = api.put("/v1/runbooks/oom-mock", json=doc(mode="pr"), headers=AUTH)
    assert res.status_code == 200
    body = res.json()
    assert (body["name"], body["version"], body["mode"], body["mode_forced"], body["created_by"]) == ("oom-mock", 1, "dry_run", True, "sre@example.com")
    assert api.get("/v1/runbooks/oom-mock").json()["mode"] == "dry_run"


def test_an_update_keeps_the_requested_mode_and_checks_the_version(api):
    api.put("/v1/runbooks/oom-mock", json=doc(), headers=AUTH)
    ok = api.put("/v1/runbooks/oom-mock", json={**doc(mode="pr"), "expected_version": 1}, headers=AUTH).json()
    assert (ok["version"], ok["mode"], ok["mode_forced"]) == (2, "pr", False)
    stale = api.put("/v1/runbooks/oom-mock", json={**doc(), "expected_version": 1}, headers=AUTH)
    assert stale.status_code == 409
    assert api.put("/v1/runbooks/oom-mock", json={**doc(), "expected_version": "1"}, headers=AUTH).status_code == 422


def test_an_invalid_document_is_refused_with_every_problem(api):
    res = api.put("/v1/runbooks/oom-mock", json=doc(max_files=99, paths={"allow": ["**"]}), headers=AUTH)
    assert res.status_code == 422 and len(res.json()["detail"]["problems"]) == 2
    assert api.put("/v1/runbooks/other", json=doc(name="oom-mock"), headers=AUTH).status_code == 422
    assert api.get("/v1/runbooks").json()["runbooks"] == []


def test_enabled_filter_history_and_delete(api):
    api.put("/v1/runbooks/a-one", json=doc(name="a-one"), headers=AUTH)
    api.put("/v1/runbooks/b-two", json=doc(name="b-two", enabled=False), headers=AUTH)
    assert [r["name"] for r in api.get("/v1/runbooks").json()["runbooks"]] == ["a-one", "b-two"]
    assert [r["name"] for r in api.get("/v1/runbooks", params={"enabled": "true"}).json()["runbooks"]] == ["a-one"]
    assert [h["action"] for h in api.get("/v1/runbooks/a-one/history").json()] == ["create"]
    assert api.delete("/v1/runbooks/a-one", headers=AUTH, params={"expected_version": 7}).status_code == 409
    assert api.delete("/v1/runbooks/a-one", headers=AUTH).json() == {"deleted": "a-one"}
    assert api.delete("/v1/runbooks/a-one", headers=AUTH).status_code == 404
    assert api.get("/v1/runbooks/a-one").status_code == 404


def test_validate_needs_no_token_and_stores_nothing(api):
    ok = api.post("/v1/runbooks/validate", json=doc()).json()
    assert ok["valid"] is True and ok["runbook"]["mode"] == "dry_run"
    bad = api.post("/v1/runbooks/validate", json=doc(max_files=0)).json()
    assert bad["valid"] is False and bad["problems"]
    assert api.get("/v1/runbooks").json()["runbooks"] == []


# ------------------------------------------------------------------ the repository map
def route_doc(**over):
    """The first shape: one route with its own match. It is read as a map of one app named after the entry."""
    base = {
        "name": "eks-infra",
        "description": "Platform workloads live in the EKS infrastructure repository.",
        "match": {"failure_families": ["*"], "namespaces": ["monitoring", "oom-*"]},
        "route": {"repository": "demo", "config_paths": ["eks/**"]},
        "instructions": "Platform add-ons are configured in eks/.",
    }
    base.update(over)
    return base


def map_doc(*apps, **over):
    base = {
        "name": "workload-repo-routing",
        "description": "Which repository owns which app.",
        "route": {"apps": list(apps) or [app()]},
        "instructions": "Kept by the platform team.",
    }
    base.update(over)
    return base


def app(name="platform", **over):
    base = {"name": name, "namespaces": ["monitoring", "oom-*"], "repository": "demo", "config_paths": ["eks/**"]}
    base.update(over)
    return base


def test_a_map_is_normalised_app_by_app_and_never_changes_code():
    out = normalize_runbook(map_doc(app(), app("payments", repository="demo-payments", branch="release/2", workloads=["payments-*"], failure_families=["OOM"], description="Payments API")))
    assert out["mode"] == "analysis" and out["enabled"] is True and "match" not in out
    first, second = out["route"]["apps"]
    assert first == {
        "name": "platform", "enabled": True, "failure_families": ["*"], "namespaces": ["monitoring", "oom-*"],
        "workloads": ["*"], "repository": "demo", "config_paths": ["eks/**"],
    }
    assert second["branch"] == "release/2" and second["failure_families"] == ["oom"] and second["description"] == "Payments API"
    assert out["instructions"] == "Kept by the platform team."
    assert normalize_runbook(out) == out


def test_the_first_shape_becomes_a_map_of_one_app_named_after_the_entry():
    out = normalize_runbook(route_doc())
    assert "match" not in out and out["mode"] == "analysis"
    assert out["route"]["apps"] == [
        {
            "name": "eks-infra", "enabled": True, "failure_families": ["*"], "namespaces": ["monitoring", "oom-*"],
            "workloads": ["*"], "repository": "demo", "config_paths": ["eks/**"],
        }
    ]
    assert normalize_runbook(out) == out


def test_an_app_may_name_a_branch_and_cover_every_namespace():
    out = normalize_runbook(map_doc(app(namespaces=["*"], repository="md service", branch="release/1.2", config_paths=[])))
    assert out["route"]["apps"][0]["branch"] == "release/1.2" and out["route"]["apps"][0]["namespaces"] == ["*"]
    assert out["route"]["apps"][0]["repository"] == "md service" and out["route"]["apps"][0]["config_paths"] == []


@pytest.mark.parametrize(
    "over, fragment",
    [
        ({"route": {"repository": "", "config_paths": []}}, ".repository"),
        ({"route": {"repository": "../other"}}, ".repository"),
        ({"route": {"repository": "@default"}}, ".repository"),
        ({"route": {"repository": "r", "branch": "a..b"}}, ".branch"),
        ({"route": {"repository": "r", "branch": "main/"}}, ".branch"),
        ({"route": {"repository": "r", "config_paths": [".github/**"]}}, "never writable"),
        ({"route": {"repository": "r", "config_paths": ["../x"]}}, "relative"),
        ({"route": "demo"}, "route must be an object"),
        ({"mode": "pr"}, "mode analysis"),
        ({"paths": {"allow": ["eks/**"]}}, "does not take paths"),
        ({"max_files": 1}, "does not take max_files"),
        ({"quantity": {"resource": "memory"}}, "does not take quantity"),
        ({"match": {"failure_families": ["*"], "namespaces": []}}, ".namespaces"),
        ({"name": "Eks Infra"}, "name must be"),
    ],
)
def test_an_invalid_route_is_refused(over, fragment):
    with pytest.raises(RunbookInvalid) as caught:
        normalize_runbook(route_doc(**over))
    assert any(fragment in p for p in caught.value.problems), caught.value.problems


@pytest.mark.parametrize(
    "doc_, fragment",
    [
        (map_doc(app(), app()), "app platform is listed twice"),
        (map_doc(app("Platform"), app("platform")), "name must be"),
        (map_doc(app(repository="")), "app platform.repository"),
        (map_doc(app(namespaces=[])), "app platform.namespaces is required"),
        (map_doc(app(branch="a..b")), "app platform.branch"),
        (map_doc(app(config_paths=[".pipeline/**"])), "never writable"),
        (map_doc(app(failure_families=["Not Valid!"])), "failure_families"),
        (map_doc(app(enabled="yes")), "enabled must be true or false"),
        (map_doc(app(description="x" * 401)), "description must be text"),
        (map_doc("platform"), "apps[0] must be an object"),
        ({**map_doc(), "route": {"apps": []}}, "must list at least one app"),
        ({**map_doc(), "route": {"apps": [app() for _ in range(101)]}}, "more than 100 apps"),
        ({**map_doc(), "match": {"namespaces": ["x"]}}, "belong to each app"),
        ({**map_doc(), "route": {"apps": [app()], "repository": "r"}}, "belong to each app"),
        (map_doc(mode="pr"), "mode analysis"),
    ],
)
def test_an_invalid_map_is_refused_with_the_app_named(doc_, fragment):
    with pytest.raises(RunbookInvalid) as caught:
        normalize_runbook(doc_)
    assert any(fragment in p for p in caught.value.problems), caught.value.problems


def test_every_problem_of_every_app_is_listed_at_once():
    with pytest.raises(RunbookInvalid) as caught:
        normalize_runbook(map_doc(app("a", repository=""), app("b", namespaces=[]), app("c", branch="x..y")))
    assert len(caught.value.problems) == 3


def test_a_runbook_that_changes_code_cannot_claim_the_analysis_mode_or_every_family():
    with pytest.raises(RunbookInvalid) as caught:
        normalize_runbook(doc(mode="analysis"))
    assert any("mode" in p for p in caught.value.problems)
    with pytest.raises(RunbookInvalid):
        normalize_runbook(doc(match={"failure_families": ["*"], "namespaces": ["oom-*"]}))


def test_a_new_map_keeps_its_mode_unlike_a_runbook(api):
    res = api.put("/v1/runbooks/workload-repo-routing", json=map_doc(app(), app("payments", repository="demo-payments", branch="main")), headers=AUTH)
    assert res.status_code == 200
    body = res.json()
    assert (body["mode"], body["mode_forced"], body["version"]) == ("analysis", False, 1)
    assert [a["name"] for a in body["route"]["apps"]] == ["platform", "payments"]
    assert [r["name"] for r in api.get("/v1/runbooks", params={"enabled": "true"}).json()["runbooks"]] == ["workload-repo-routing"]
    changed = {**map_doc(app(branch="main")), "expected_version": 1}
    assert api.put("/v1/runbooks/workload-repo-routing", json=changed, headers=AUTH).json()["route"]["apps"][0]["branch"] == "main"


def test_a_stored_first_shape_route_is_read_back_as_a_map_once_saved_again(api):
    assert api.put("/v1/runbooks/eks-infra", json=route_doc(), headers=AUTH).json()["route"]["apps"][0]["name"] == "eks-infra"
    assert api.post("/v1/runbooks/validate", json=route_doc()).json()["runbook"]["route"]["apps"][0]["repository"] == "demo"


# ------------------------------------------------------------------ the dependency update runbook
def scope(name="shared-infra", **over):
    return {"name": name, "repository": "demo", "branch": "master", "paths": {"include": ["eks/**"], "exclude": ["**/examples/**"]}, "ecosystems": ["terraform", "docker"], **over}


def dep_doc(*scopes, **over):
    return {"name": "dependency-update", "dependencies": {"scopes": list(scopes) or [scope()]}, **over}


def test_a_dependency_runbook_is_normalised_scope_by_scope_and_never_changes_code():
    spec = normalize_runbook(dep_doc(scope(ecosystems=["Terraform", "terraform", "dotnet"]), scope("agent", repository="tf-infra-sre-ai-agent", branch="", paths=None)))
    assert spec["mode"] == "dependency" and spec["enabled"] is True and "paths" not in spec and "route" not in spec
    first, second = spec["dependencies"]["scopes"]
    assert first["ecosystems"] == ["terraform", "dotnet"] and first["paths"] == {"include": ["eks/**"], "exclude": ["**/examples/**"]}
    assert second["paths"] == {"include": [], "exclude": []} and "branch" not in second  # no filter: the whole repository, its default branch


@pytest.mark.parametrize(
    "document,fragment",
    [
        (dep_doc(scope(ecosystems=[])), "ecosystems is required"),
        (dep_doc(scope(ecosystems=["cobol"])), "'cobol' is not one of"),
        (dep_doc(scope(repository="")), "repository must be the name"),
        (dep_doc(scope(paths={"include": ["/etc/**"]})), "relative path pattern"),
        (dep_doc(scope(paths={"include": ["../x"]})), "relative path pattern"),
        (dep_doc(scope(branch="a..b")), "not a valid branch name"),
        (dep_doc(scope(), scope()), "listed twice"),
        (dep_doc(scope(), scope("other")), "already scoped"),
        (dep_doc(), None),
        ({"name": "dependency-update", "dependencies": {"scopes": []}}, "at least one scope"),
        (dep_doc(mode="pr"), "mode dependency"),
        (dep_doc(quantity={"resource": "memory"}), "does not take quantity"),
        (dep_doc(match={"namespaces": ["x"]}), "does not take match"),
    ],
)
def test_an_invalid_dependency_runbook_is_refused_with_the_scope_named(document, fragment):
    if fragment is None:
        normalize_runbook(document)
        return
    with pytest.raises(RunbookInvalid) as caught:
        normalize_runbook(document)
    assert any(fragment in p for p in caught.value.problems)


def test_a_scope_may_let_the_analyser_take_major_upgrades_within_a_bounded_budget():
    [only] = normalize_runbook(dep_doc(scope(ecosystems=["dotnet"], upgrade={"enabled": True})))["dependencies"]["scopes"]
    assert only["upgrade"] == {"enabled": True, "max_files": 40, "max_changed_lines": 400}
    [sized] = normalize_runbook(dep_doc(scope(upgrade={"max_files": 60, "max_changed_lines": 600})))["dependencies"]["scopes"]
    assert sized["upgrade"]["max_files"] == 60
    [none] = normalize_runbook(dep_doc(scope()))["dependencies"]["scopes"]
    assert "upgrade" not in none  # without the block the analyser takes no major upgrade there
    for bad, fragment in (({"max_files": 61}, "from 1 to 60"), ({"max_changed_lines": 0}, "from 1 to 600"), ({"enabled": "yes"}, "true or false"), ({"allow": ["**"]}, "does not take allow"), ("yes", "must be an object")):
        with pytest.raises(RunbookInvalid) as caught:
            normalize_runbook(dep_doc(scope(upgrade=bad)))
        assert any(fragment in p for p in caught.value.problems)


def test_the_scope_endpoint_serves_only_enabled_scopes_with_the_managers_their_ecosystems_switch_on(api):
    assert api.get("/v1/dependency-scope").json() == {"scopes": [], "count": 0}
    res = api.put("/v1/runbooks/dependency-update", json=dep_doc(scope(ecosystems=["python", "helm"]), scope("old", repository="x", enabled=False)), headers=AUTH)
    assert res.status_code == 200 and res.json()["mode"] == "dependency" and res.json()["mode_forced"] is False and res.json()["version"] == 1
    body = api.get("/v1/dependency-scope").json()
    assert body["count"] == 1 and body["scopes"][0]["repository"] == "demo" and body["scopes"][0]["runbook"] == "dependency-update"
    assert body["scopes"][0]["managers"] == ["pip_requirements", "pep621", "poetry", "pipenv", "helm-values", "helmv3"]
    api.put("/v1/runbooks/dependency-update", json={**dep_doc(scope()), "enabled": False, "expected_version": 1}, headers=AUTH)
    assert api.get("/v1/dependency-scope").json()["count"] == 0  # a disabled runbook scopes nothing
    assert api.get("/v1/runbooks").json()["limits"]["dependency"]["ecosystems"]["dotnet"] == ["nuget"]


def test_the_scope_endpoint_ignores_runbooks_that_change_code_and_maps(api):
    api.put("/v1/runbooks/workload-repo-routing", json=map_doc(app()), headers=AUTH)
    api.put("/v1/runbooks/oom-mock-memory-increase", json=doc(), headers=AUTH)
    assert api.get("/v1/dependency-scope").json()["count"] == 0
