from functools import partial

import pytest
from conftest import ROOT
from test_engine import actions, emit
from test_outbox import FakeAdo

from engine.core import GROUP_FAMILY, GROUP_RELATION, Engine
from engine.outbox import OutboxWorker, WorkerSettings
from engine.policy import Policy

NODE = "ip-10-0-1-5"
TRIO = [("payments", "api"), ("orders", "web"), ("payments", "worker")]


def fail(engine, clock, namespace, workload, *, node=NODE, severity="warning", family="oom"):
    return emit(
        engine, clock, namespace=namespace, workload=workload, node=node, severity=severity, failure_family=family,
        source_key=f"k-{namespace}-{workload}", pod=f"{workload}-6d4f8b7c9d-abcde",
    )


def recover(engine, clock, namespace, workload, *, node=NODE):
    return emit(
        engine, clock, kind="healthy", namespace=namespace, workload=workload, node=node, failure_family="oom",
        source_key=f"k-{namespace}-{workload}",
    )


def node_alert(engine, clock, alertname="NodeNotReady", node=NODE, severity="critical"):
    return emit(
        engine, clock, source="alertmanager", source_key=f"am-{alertname}-{node}", namespace="", workload=f"node/{node}", pod="",
        node=node, failure_family=f"alert:{alertname.lower()}", severity=severity,
    )


def reporters(engine, clock, specs):
    """k8sengine re-lists every failing workload each pass; a spec is (namespace, workload) or (namespace, workload, kwargs)."""
    return [partial(fail, engine, clock, spec[0], spec[1], **(spec[2] if len(spec) > 2 else {})) for spec in specs]


def run(engine, clock, seconds, failing=(), each=None, step=30):
    """Advance like the runtime: failing workloads report again, then the group pass and the timers run."""
    for _ in range(int(seconds // step)):
        clock.advance(step)
        for report in failing:
            report()
        engine.evaluate_groups()
        engine.evaluate_due()
        if each:
            each()


def parents(store):
    return [i for i in store.list_incidents() if i.failure_family == GROUP_FAMILY]


def incident(store, workload):
    return next(i for i in store.list_incidents() if i.workload == workload)


def ticketed(store):
    return {r["incident_id"] for r in actions(store, "ado_create")}


def policy_with(**node):
    raw = Policy.load(str(ROOT / "policy" / "default.yaml"))._raw
    raw["grouping"]["node"].update(node)
    return Policy(raw, "t")


# ------------------------------------------------------------------ when a group forms


def test_three_workloads_in_two_namespaces_on_one_node_open_one_parent_and_one_ticket(active_engine, store, clock):
    run(active_engine, clock, 900, reporters(active_engine, clock, TRIO))
    [parent] = parents(store)
    children = [i for i in store.list_incidents() if i.failure_family != GROUP_FAMILY]
    assert len(children) == 3 and all(c.group_id == parent.id for c in children)
    assert parent.workload == f"node/{NODE}" and parent.namespace == "" and parent.sev == "SEV3"
    assert "Suspected node disruption" in parent.summary and NODE in parent.summary and "payments/api" in parent.summary
    with store.transaction() as tx:
        assert all(tx.parent_ids(c.id, GROUP_RELATION) == [parent.id] for c in children)
        assert [e for e in store.incident_events(children[0].id) if e["kind"] == "grouped"]
    # the parent is ticketed; past their own ticket threshold the children are not
    assert parent.state == "ACTIVE" and ticketed(store) == {parent.id}
    assert all(c.state == "CANDIDATE" and c.ticket_requested_at is None for c in children)


@pytest.mark.parametrize(
    "specs",
    [
        [("payments", "api"), ("payments", "worker"), ("payments", "web")],
        [("payments", "api"), ("orders", "web")],
        [("payments", "api", {"node": "n1"}), ("orders", "web", {"node": "n2"}), ("billing", "db", {"node": "n3"})],
        [("payments", "api")] * 4,
    ],
    ids=["one-namespace", "two-workloads", "different-nodes", "replicas-of-one-workload"],
)
def test_no_group_below_the_threshold(active_engine, store, clock, specs):
    run(active_engine, clock, 120, reporters(active_engine, clock, specs))
    assert parents(store) == []
    assert all(i.group_id is None for i in store.list_incidents())


def test_failures_spread_beyond_the_window_are_not_grouped(active_engine, store, clock):
    for namespace, workload in TRIO:
        fail(active_engine, clock, namespace, workload)
        active_engine.evaluate_groups()
        clock.advance(400)
    active_engine.evaluate_groups()
    assert parents(store) == []


def test_node_evidence_lowers_the_bar_to_two_workloads(active_engine, store, clock):
    fail(active_engine, clock, "payments", "api")
    fail(active_engine, clock, "payments", "worker")
    node_alert(active_engine, clock)
    active_engine.evaluate_groups()
    [parent] = parents(store)
    assert parent.source_severity == "critical" and "Node signal: nodenotready" in parent.summary
    assert {i.group_id for i in store.list_incidents() if i.id != parent.id} == {parent.id}  # the alert's own incident is a child too


def test_node_evidence_with_a_single_workload_is_not_a_group(active_engine, store, clock):
    fail(active_engine, clock, "payments", "api")
    node_alert(active_engine, clock, "NodeMemoryPressure")
    active_engine.evaluate_groups()
    assert parents(store) == []


def test_stale_node_evidence_does_not_count(active_engine, store, clock):
    node_alert(active_engine, clock)
    clock.advance(1000)
    fail(active_engine, clock, "payments", "api")
    fail(active_engine, clock, "payments", "worker")
    active_engine.evaluate_groups()
    assert parents(store) == []


def test_late_failures_join_the_open_group_but_older_ones_do_not(active_engine, store, clock):
    old = reporters(active_engine, clock, [("billing", "old")])
    run(active_engine, clock, 3600, old)
    run(active_engine, clock, 120, old + reporters(active_engine, clock, TRIO))
    [parent] = parents(store)
    assert incident(store, "old").group_id is None
    run(active_engine, clock, 90, old + reporters(active_engine, clock, TRIO + [("shop", "late")]))
    assert incident(store, "late").group_id == parent.id and incident(store, "old").group_id is None


def test_the_node_is_remembered_per_source(engine, store, clock):
    fail(engine, clock, "payments", "api", node="n1")
    fail(engine, clock, "payments", "api", node="n2")
    fail(engine, clock, "payments", "api", node="n1")
    assert incident(store, "api").active_sources["k-payments-api"]["nodes"] == ["n1", "n2"]


# ------------------------------------------------------------------ tickets while grouped


def test_a_critical_child_keeps_its_own_ticket(active_engine, store, clock):
    specs = [("payments", "api", {"severity": "critical"}), ("orders", "web"), ("payments", "worker")]
    run(active_engine, clock, 700, reporters(active_engine, clock, specs))
    [parent] = parents(store)
    api, web, worker = (incident(store, w) for w in ("api", "web", "worker"))
    assert api.group_id == web.group_id == worker.group_id == parent.id
    assert ticketed(store) == {parent.id, api.id}
    assert web.ticket_requested_at is None and worker.ticket_requested_at is None


def test_the_severity_override_can_be_switched_off(store, clock):
    engine = Engine(store, policy_with(ticket_override_severity=None), mode="active", clock=clock)
    specs = [("payments", "api", {"severity": "critical"}), ("orders", "web"), ("payments", "worker")]
    run(engine, clock, 700, reporters(engine, clock, specs))
    [parent] = parents(store)
    assert ticketed(store) == {parent.id}


def test_node_evidence_does_not_keep_a_ticket_beside_the_parent(active_engine, store, clock):
    run(active_engine, clock, 700, reporters(active_engine, clock, [("payments", "api"), ("payments", "worker")]) + [partial(node_alert, active_engine, clock)])
    [parent] = parents(store)
    assert ticketed(store) == {parent.id}


def test_shadow_mode_records_only_the_parent_ticket(engine, store, clock):
    run(engine, clock, 900, reporters(engine, clock, TRIO))
    [parent] = parents(store)
    assert [(r["incident_id"], r["state"]) for r in actions(store, "ado_create")] == [(parent.id, "shadow")]


def test_children_with_a_ticket_are_linked_to_the_parent_ticket_once(active_engine, store, clock):
    ado = FakeAdo()
    worker = OutboxWorker(store, ado=ado, strands=None, clock=clock, settings=WorkerSettings(max_attempts=3))
    specs = [("payments", "api", {"severity": "critical"}), ("orders", "web", {"severity": "critical"}), ("payments", "worker")]
    run(active_engine, clock, 600, reporters(active_engine, clock, specs), each=lambda: worker.run_once("ado"))
    [parent] = parents(store)
    api, web, wrk = (incident(store, w) for w in ("api", "web", "worker"))
    assert parent.ado_id and api.ado_id and web.ado_id and not wrk.ado_id
    for child in (api, web):
        assert ado.items[child.ado_id]["related"] == [parent.ado_id]
        assert any(f"Grouped under #{parent.ado_id}" in comment for comment in ado.items[child.ado_id]["comments"])
        assert child.state == "ACTIVE" and child.ado_closed is False  # linking changes nothing about its own lifecycle
    assert sorted(r["state"] for r in actions(store, "ado_group_link")) == ["sent", "sent"]


# ------------------------------------------------------------------ recovery and release


def test_a_child_that_outlives_the_node_recovery_gets_its_own_ticket_after_the_release_delay(active_engine, store, clock):
    trio = reporters(active_engine, clock, TRIO)
    run(active_engine, clock, 240, trio)
    [parent] = parents(store)
    recover(active_engine, clock, "orders", "web")
    recover(active_engine, clock, "payments", "worker")
    api_only = trio[:1]

    run(active_engine, clock, 540, api_only)  # past api's own ticket threshold, inside the 10 minute release delay
    assert store.get_incident(parent.id).state == "VERIFYING"
    api = incident(store, "api")
    assert api.group_id == parent.id and api.ticket_requested_at is None and parent.id in ticketed(store)

    run(active_engine, clock, 180, api_only)
    api = incident(store, "api")
    assert api.state == "ACTIVE" and api.ticket_requested_at is not None
    assert api.id in ticketed(store)


def test_the_group_resolves_when_the_node_recovers_and_each_child_recovers_on_its_own(active_engine, store, clock):
    trio = reporters(active_engine, clock, TRIO)
    run(active_engine, clock, 400, trio)  # long enough for the children to be confirmed
    [parent] = parents(store)
    assert {i.state for i in store.list_incidents() if i.id != parent.id} == {"CANDIDATE"}
    for namespace, workload in TRIO:
        recover(active_engine, clock, namespace, workload)
    run(active_engine, clock, 2400)
    assert store.get_incident(parent.id).state == "RESOLVED"
    assert len(actions(store, "ado_resolve")) == 1 and ticketed(store) == {parent.id}
    children = [i for i in store.list_incidents() if i.id != parent.id]
    assert {c.state for c in children} == {"RESOLVED"} and all(c.recovered_at is not None for c in children)


# ------------------------------------------------------------------ policy


def test_default_policy_enables_node_grouping_with_the_agreed_thresholds():
    rule = Policy.load(str(ROOT / "policy" / "default.yaml")).resolve("payments", "api").node_grouping
    assert rule.enabled and (rule.min_workloads, rule.min_namespaces, rule.window_seconds) == (3, 2, 300)
    assert rule.evidence_min_workloads == 2 and rule.release_after_seconds == 600 and rule.ticket_override_severity == "critical"
    assert "alert:nodenotready" in rule.evidence_families and "alert:nodememorypressure" in rule.evidence_families


@pytest.mark.parametrize("mutate", [lambda raw: raw.pop("grouping"), lambda raw: raw["grouping"]["node"].update(enabled=False)])
def test_grouping_is_off_without_the_section_or_when_disabled(store, clock, mutate):
    raw = Policy.load(str(ROOT / "policy" / "default.yaml"))._raw
    mutate(raw)
    engine = Engine(store, Policy(raw, "t"), mode="active", clock=clock)
    run(engine, clock, 700, reporters(engine, clock, TRIO))
    assert parents(store) == [] and all(i.group_id is None for i in store.list_incidents())
    assert len(ticketed(store)) == 3  # without grouping every workload opens its own ticket


@pytest.mark.parametrize(
    "change",
    [{"min_workloads": 1}, {"min_namespaces": 0}, {"window_seconds": -1}, {"enabled": "yes"}, {"ticket_override_severity": "severe"}, {"evidence_families": "alert:nodenotready"}],
)
def test_invalid_grouping_policy_fails_at_startup(change):
    with pytest.raises(ValueError):
        policy_with(**change)
