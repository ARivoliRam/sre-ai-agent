import pytest
from conftest import ROOT, T0, FakeClock
from fastapi.testclient import TestClient

from app import create_app
from engine.bus import InlineBus
from engine.config import Settings
from engine.core import Engine
from engine.events import Event
from engine.exceptions import ExceptionBook, ExceptionRule, Screening, load_rules, record_hits, screen_event, screen_k8sengine
from engine.policy import Policy
from engine.runbooks import RunbookInvalid, normalize_runbook
from engine.sources import K8sEngineIncident, k8sengine_event
from engine.store import MemoryStore

TOKEN = "s3cret-token"
AUTH = {"Authorization": f"Bearer {TOKEN}", "X-Actor": "sre@example.com"}
SETTINGS = Settings(
    mode="shadow", cluster="eks-demo", environment="staging", policy_path="", migrations_path="", db_conninfo="",
    pool_max=1, queue_url="", aws_region="us-east-1", sqs_wait_seconds=0, eval_batch=10, signal_retention_days=14,
    runbook_write_token=TOKEN,
)
KESTREL = (
    '2026-10-29T08:00:00Z {"@t":"2026-10-29T08:00:00Z","@m":"Overriding address(es) \'\\"http://*:8080\\"\'. Binding to endpoints '
    'defined via IConfiguration and/or UseKestrel() instead.","@i":"88de3686","@l":"Warning","application":"Demo.Importer"}'
)
REAL_ERROR = "2026-10-29T08:00:01Z [08:00:01 ERR] Error executing service, the bucket password=hunter2 is unreachable"


def rule(name="kestrel-address", **over):
    base = {"name": name, "namespaces": ["demo-importer"], "contains": ["Overriding address(es)", "Binding to endpoints defined via IConfiguration"]}
    base.update(over)
    return base


def doc(*rules, **over):
    base = {"name": "known-noise", "description": "Known harmless log lines.", "exceptions": list(rules) or [rule()]}
    base.update(over)
    return base


def k8sengine(lines, **over):
    base = {
        "incident_id": "k8s-demo-importer-1", "incident_key": "key-import", "cluster": "eks-demo", "namespace": "demo-importer",
        "workload": "demo-importer", "severity": "warning",
        "summary": f"Pod demo-importer/demo-importer-6d4f8b7c9d-abcde logs contain warning error patterns: {lines[:3]}",
        "signals": {
            "name": "demo-importer-6d4f8b7c9d-abcde", "node": "ip-1", "phase": "Running", "reasons": [], "restart_count": 0,
            "log_error_matches": lines, "observed_at": "2026-10-29T08:00:00+00:00",
        },
    }
    base.update(over)
    return base


class Ticks:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


# ------------------------------------------------------------------ the document
def test_a_good_document_is_normalised_with_defaults():
    out = normalize_runbook(doc())
    assert out["mode"] == "ignore" and out["enabled"] is True and "match" not in out
    assert out["exceptions"] == [
        {
            "name": "kestrel-address", "enabled": True, "failure_families": ["log_error"], "namespaces": ["demo-importer"],
            "workloads": ["*"], "contains": ["Overriding address(es)", "Binding to endpoints defined via IConfiguration"],
        }
    ]
    assert normalize_runbook(out) == out


def test_a_rule_may_ignore_an_alert_of_a_namespace_prefix_and_keeps_its_own_details():
    out = normalize_runbook(
        doc(rule("pod-not-ready", description="Batch pods", namespaces=["demo-*"], workloads=["batch-*"], failure_families=["ALERT:KubePodNotReady"], contains=["nightly import"], enabled=False))
    )
    [found] = out["exceptions"]
    assert found["failure_families"] == ["alert:kubepodnotready"] and found["workloads"] == ["batch-*"] and found["enabled"] is False
    assert found["description"] == "Batch pods"


@pytest.mark.parametrize(
    "bad, fragment",
    [
        (rule(namespaces=["*"]), "a bare * is not allowed"),
        (rule(namespaces=[]), ".namespaces is required"),
        (rule(failure_families=["crashloop"]), "failure_families"),
        (rule(failure_families=["oom"]), "failure_families"),
        (rule(failure_families=["image_or_config"]), "failure_families"),
        (rule(contains=[]), ".contains is required"),
        (rule(contains="Overriding address(es)"), ".contains is required"),
        (rule(contains=["short"]), "at least one text of 8 characters"),
        (rule(contains=["x" * 301]), "printable text of 1-300"),
        (rule(contains=["first line\nsecond line is long"]), "printable text"),
        (rule(contains=[f"term number {i}" for i in range(11)]), "more than 10 texts"),
        (rule(name="Not Valid"), "name must be"),
        (rule(enabled="yes"), "enabled must be true or false"),
        (rule(description="x" * 401), "description must be text"),
        ("kestrel", "must be an object"),
    ],
)
def test_an_unsafe_or_malformed_rule_is_refused_with_its_name(bad, fragment):
    with pytest.raises(RunbookInvalid) as caught:
        normalize_runbook(doc(bad))
    assert any(fragment in p for p in caught.value.problems), caught.value.problems


@pytest.mark.parametrize(
    "over, fragment",
    [
        ({"mode": "pr"}, "mode ignore"),
        ({"paths": {"allow": ["eks/**"]}}, "does not take paths"),
        ({"route": {"apps": []}}, "does not take route"),
        ({"match": {"namespaces": ["x"]}}, "does not take match"),
        ({"exceptions": []}, "at least one rule"),
        ({"exceptions": [rule()] * 2}, "listed twice"),
        ({"name": "Known Noise"}, "name must be"),
        ({"exceptions": [rule(name=f"rule-{i}") for i in range(201)]}, "more than 200 rules"),
    ],
)
def test_an_invalid_entry_is_refused(over, fragment):
    with pytest.raises(RunbookInvalid) as caught:
        normalize_runbook(doc(**over))
    assert any(fragment in p for p in caught.value.problems), caught.value.problems


def test_every_problem_of_every_rule_is_listed_at_once():
    with pytest.raises(RunbookInvalid) as caught:
        normalize_runbook(doc(rule("a", namespaces=["*"]), rule("b", contains=[]), rule("c", failure_families=["oom"])))
    assert len(caught.value.problems) == 3


# ------------------------------------------------------------------ matching
def test_a_rule_needs_every_text_and_ignores_case():
    found = ExceptionRule("e", "r", ("demo-importer",), ("*",), frozenset({"log_error"}), ("overriding address(es)", "binding to endpoints"))
    assert found.matches(KESTREL) and found.matches(KESTREL.upper())
    assert not found.matches("Overriding address(es) only") and not found.matches(REAL_ERROR)
    assert found.key == "e/r"


def test_a_rule_covers_only_its_namespaces_workloads_and_families():
    found = ExceptionRule("e", "r", ("demo-*",), ("import*",), frozenset({"log_error"}), ("x" * 8,))
    assert found.covers("demo-importer", "importer", "log_error")
    assert not found.covers("payments", "importer", "log_error")
    assert not found.covers("demo-importer", "other", "log_error")
    assert not found.covers("demo-importer", "importer", "crashloop")


# ------------------------------------------------------------------ the book
def book_of(store, *docs, ttl=30.0, clock=None):
    for body in docs:
        store.save_runbook(normalize_runbook(body), "a@x", 0, T0)
    return ExceptionBook(store, ttl_seconds=ttl, clock=clock or Ticks())


def test_the_book_reads_enabled_rules_of_enabled_entries_only(store):
    book = book_of(
        store,
        doc(rule(), rule("off", enabled=False, contains=["something else entirely"])),
        doc(rule("other"), name="switched-off", enabled=False),
        {"name": "a-runbook", "match": {"failure_families": ["oom"], "namespaces": ["x-*"]}, "paths": {"allow": ["eks/**"]},
         "max_files": 1, "max_changed_lines": 1, "edit": {}, "instructions": "Raise it by one step, nothing else, please."},
    )
    assert [r.key for r in book.rules()] == ["known-noise/kestrel-address"]
    for row in store.list_runbooks():
        store.delete_runbook(row["name"], "a@x", T0)


def test_rules_are_kept_for_the_ttl_and_read_again_after_a_refresh(store):
    ticks = Ticks()
    book = ExceptionBook(store, ttl_seconds=30, clock=ticks)
    assert book.rules() == []
    store.save_runbook(normalize_runbook(doc()), "a@x", 0, T0)
    assert book.rules() == []
    book.refresh()
    assert len(book.rules()) == 1
    store.delete_runbook("known-noise", "a@x", T0)
    assert len(book.rules()) == 1
    ticks.now = 31
    assert book.rules() == []


def test_an_unreadable_table_keeps_the_rules_read_last_and_never_raises():
    class Flaky(MemoryStore):
        down = False

        def list_runbooks(self):
            if self.down:
                raise RuntimeError("database unavailable")
            return super().list_runbooks()

    flaky, ticks = Flaky(), Ticks()
    book = book_of(flaky, doc(), clock=ticks)
    assert len(book.rules()) == 1
    flaky.down, ticks.now = True, 31
    assert len(book.rules()) == 1
    empty = ExceptionBook(Flaky(), clock=ticks)
    empty.store.down = True
    assert empty.rules() == []


def test_an_entry_that_no_longer_passes_the_gate_is_skipped_whole():
    store = MemoryStore()
    book_of(store, doc(rule("good"), name="good-entry"))
    spec = normalize_runbook(doc(rule("loose"), name="loose-entry"))
    spec["exceptions"][0]["namespaces"] = ["*"]  # as if the limits had been tightened since it was saved
    store.runbooks["loose-entry"] = {"name": "loose-entry", "version": 1, "spec": spec}
    assert [r.key for r in load_rules(store.list_runbooks())] == ["good-entry/good"]


def test_screening_splits_lines_into_ignored_and_kept(store):
    book = book_of(store, doc())
    result = book.screen("demo-importer", "demo-importer", "log_error", [KESTREL, REAL_ERROR])
    assert result.kept == [REAL_ERROR] and [line for _, line in result.ignored] == [KESTREL] and not result.all_ignored
    assert book.screen("payments", "x", "log_error", [KESTREL]).kept == [KESTREL]
    assert book.screen("demo-importer", "demo-importer", "log_error", []).ignored == []
    for row in store.list_runbooks():
        store.delete_runbook(row["name"], "a@x", T0)


# ------------------------------------------------------------------ the signals
def parsed(lines, **over):
    incident = K8sEngineIncident(**k8sengine(lines, **over))
    return incident, k8sengine_event(incident, cluster="eks-demo", environment="staging", now=T0)


def test_a_log_signal_whose_every_line_is_ignored_is_dropped():
    book = book_of(MemoryStore(), doc())
    incident, event = parsed([KESTREL])
    assert event.failure_family == "log_error"
    kept, screening = screen_k8sengine(book, incident, event)
    assert kept is None and screening.all_ignored


def test_a_log_signal_with_other_lines_goes_on_with_those_only():
    book = book_of(MemoryStore(), doc())
    incident, event = parsed([KESTREL, REAL_ERROR])
    kept, screening = screen_k8sengine(book, incident, event)
    assert kept is not None and not screening.all_ignored and len(screening.ignored) == 1
    assert kept.error_template == REAL_ERROR and "Overriding address" not in kept.summary and "Error executing service" in kept.summary


def test_a_failing_pod_is_never_screened_whatever_its_log_says():
    book = book_of(MemoryStore(), doc())
    incident, event = parsed([KESTREL], signals={**k8sengine([KESTREL])["signals"], "reasons": ["CrashLoopBackOff"], "restart_count": 5})
    assert event.failure_family == "crashloop"
    kept, screening = screen_k8sengine(book, incident, event)
    assert kept is event and screening.ignored == []


def test_only_an_unhealthy_signal_is_screened_and_a_healthy_one_always_passes():
    book = book_of(MemoryStore(), doc(rule("alert-rule", namespaces=["demo-*"], failure_families=["alert:kubepodnotready"], contains=["nightly import"])))
    firing = Event(source="alertmanager", source_id="1", cluster="c", namespace="demo-batch", workload="batch", failure_family="alert:kubepodnotready", summary="Pod stuck during the nightly import")
    assert screen_event(book, firing).all_ignored
    assert screen_event(book, firing.model_copy(update={"kind": "healthy"})) == Screening()
    assert screen_event(book, firing.model_copy(update={"failure_family": "crashloop"})) == Screening()
    assert not screen_event(book, firing.model_copy(update={"summary": "Pod stuck for another reason"})).ignored


def test_hits_are_counted_once_per_rule_with_a_redacted_sample(store):
    book = book_of(store, doc())
    screening = book.screen("demo-importer", "demo-importer", "log_error", [KESTREL + " password=hunter2", KESTREL])
    record_hits(store, screening, "demo-importer", "demo-importer", T0)
    record_hits(store, screening, "demo-importer", "demo-importer", T0)
    [hit] = store.exception_hits()
    assert (hit["entry"], hit["rule"], hit["namespace"], hit["workload"], hit["hits"]) == ("known-noise", "kestrel-address", "demo-importer", "demo-importer", 2)
    assert "hunter2" not in hit["sample"] and len(hit["sample"]) <= 300 and "Overriding address(es)" in hit["sample"]
    for row in store.list_runbooks():
        store.delete_runbook(row["name"], "a@x", T0)


def test_a_counting_problem_never_reaches_the_signal():
    class Broken(MemoryStore):
        def record_exception_hit(self, *args):
            raise RuntimeError("database unavailable")

    book = book_of(Broken(), doc())
    record_hits(book.store, book.screen("demo-importer", "demo-importer", "log_error", [KESTREL]), "demo-importer", "demo-importer", T0)


# ------------------------------------------------------------------ the API
@pytest.fixture
def api():
    clock = FakeClock()
    engine = Engine(MemoryStore(), Policy.load(str(ROOT / "policy" / "default.yaml")), mode="shadow", clock=clock)
    return TestClient(create_app(engine, InlineBus(engine), SETTINGS)), engine, clock


def put(client, body):
    res = client.put(f"/v1/runbooks/{body['name']}", json={**body, "expected_version": 0}, headers=AUTH)
    assert res.status_code == 200, res.text
    return res.json()


def test_a_new_exception_runbook_keeps_its_mode_unlike_a_runbook(api):
    client, _, _ = api
    saved = put(client, doc())
    assert (saved["mode"], saved["mode_forced"], saved["version"]) == ("ignore", False, 1)
    assert client.put("/v1/runbooks/bad", json={**doc(rule(namespaces=["*"]), name="bad"), "expected_version": 0}, headers=AUTH).status_code == 422
    assert client.post("/v1/runbooks/validate", json=doc()).json()["valid"] is True


def test_a_known_log_line_of_the_namespace_opens_no_incident_and_is_counted(api):
    client, _, _ = api
    put(client, doc())
    first = client.post("/v1/k8sengine", json=k8sengine([KESTREL]))
    assert first.json() == {"status": "ignored", "exception": "known-noise/kestrel-address"}
    client.post("/v1/k8sengine", json=k8sengine([KESTREL], incident_id="k8s-demo-importer-2"))
    assert client.get("/v1/incidents").json() == []
    [hit] = client.get("/v1/runbooks").json()["exception_hits"]
    assert (hit["rule"], hit["namespace"], hit["workload"], hit["hits"]) == ("kestrel-address", "demo-importer", "demo-importer", 2)


def test_other_lines_and_other_namespaces_are_investigated_as_usual(api):
    client, _, _ = api
    put(client, doc())
    assert client.post("/v1/k8sengine", json=k8sengine([REAL_ERROR])).json()["state"] == "OBSERVED"
    elsewhere = k8sengine([KESTREL], incident_id="k8s-payments-1", incident_key="key-pay", namespace="payments", workload="payments-api")
    assert client.post("/v1/k8sengine", json=elsewhere).json()["state"] == "OBSERVED"
    assert len(client.get("/v1/incidents").json()) == 2
    assert client.get("/v1/runbooks").json()["exception_hits"] == []


def test_a_signal_with_a_known_and_an_unknown_line_is_investigated_for_the_unknown_one(api):
    client, _, _ = api
    put(client, doc())
    assert client.post("/v1/k8sengine", json=k8sengine([KESTREL, REAL_ERROR])).json()["state"] == "OBSERVED"
    [incident] = client.get("/v1/incidents").json()
    assert "Error executing service" in incident["error_template"] and "Overriding" not in incident["summary"]
    assert "hunter2" not in incident["error_template"]
    assert client.get("/v1/runbooks").json()["exception_hits"][0]["hits"] == 1


def test_a_rule_applies_at_once_and_stops_at_once_when_the_runbook_is_deleted_or_disabled(api):
    client, _, _ = api
    saved = put(client, doc())
    assert client.post("/v1/k8sengine", json=k8sengine([KESTREL])).json()["status"] == "ignored"
    off = client.put("/v1/runbooks/known-noise", json={**doc(), "enabled": False, "expected_version": saved["version"]}, headers=AUTH)
    assert off.status_code == 200
    assert client.post("/v1/k8sengine", json=k8sengine([KESTREL], incident_id="k8s-demo-importer-3")).json()["state"] == "OBSERVED"
    assert client.delete("/v1/runbooks/known-noise", headers=AUTH).status_code == 200


def test_an_open_incident_for_a_now_known_line_recovers_when_k8sengine_lists_it_again(api):
    client, _, clock = api
    assert client.post("/v1/k8sengine", json=k8sengine([KESTREL])).json()["state"] == "OBSERVED"
    active = {"cluster": "eks-demo", "reviewed_at": clock().isoformat(), "active_issues": [k8sengine([KESTREL])]}
    assert client.post("/v1/k8sengine/active", json=active).json() == {"refreshed": 1, "recovered": 0}
    put(client, doc())
    clock.advance(300)
    active["reviewed_at"] = clock().isoformat()
    assert client.post("/v1/k8sengine/active", json=active).json() == {"refreshed": 0, "recovered": 1}


def test_an_older_k8sengine_that_lists_only_keys_keeps_refreshing_its_issues(api):
    client, _, clock = api
    client.post("/v1/k8sengine", json=k8sengine([KESTREL]))
    put(client, doc())
    active = {"cluster": "eks-demo", "reviewed_at": clock().isoformat(), "active_issues": [{"incident_key": "key-import"}]}
    assert client.post("/v1/k8sengine/active", json=active).json() == {"refreshed": 1, "recovered": 0}


def alert(status="firing", **labels):
    base = {"alertname": "KubePodNotReady", "namespace": "demo-batch", "pod": "batch-6d4f8b7c9d-zzzzz", "severity": "warning"}
    base.update(labels)
    return {"status": status, "labels": base, "annotations": {"summary": "Pod stuck during the nightly import"}, "startsAt": "2026-10-29T08:55:00Z", "fingerprint": "fp-batch"}


def test_an_ignored_alert_opens_nothing_but_its_resolution_still_passes(api):
    client, _, _ = api
    put(client, doc(rule("alert-rule", namespaces=["demo-*"], failure_families=["alert:kubepodnotready"], contains=["nightly import"])))
    assert client.post("/v1/alertmanager", json={"alerts": [alert()]}).json() == {"accepted": 0, "ignored": 1}
    assert client.get("/v1/incidents").json() == []
    assert client.post("/v1/alertmanager", json={"alerts": [alert("resolved")]}).json() == {"accepted": 1}
    other = alert(namespace="payments")
    assert client.post("/v1/alertmanager", json={"alerts": [other]}).json() == {"accepted": 1}


def test_a_normalized_signal_is_screened_too(api):
    client, _, _ = api
    put(client, doc())
    event = {"source": "manual", "source_id": "m1", "cluster": "c", "namespace": "demo-importer", "workload": "demo-importer", "failure_family": "log_error", "error_template": KESTREL}
    assert client.post("/v1/signals", json=event).json() == {"status": "ignored", "exception": "known-noise/kestrel-address"}
    assert client.post("/v1/signals", json={**event, "source_id": "m2", "error_template": REAL_ERROR}).status_code == 200
    assert len(client.get("/v1/incidents").json()) == 1
