from concurrent.futures import ThreadPoolExecutor

from conftest import T0, make_event  # noqa: F401
from engine.model import Incident


def emit(engine, clock, **kw):
    return engine.ingest(make_event(clock, **kw))


def tick(engine, clock, seconds, step=30, **emit_kw):
    """Advance time like k8sengine would: re-emit every step (with `emit_kw` overrides), then run the timers."""
    for _ in range(int(seconds // step)):
        clock.advance(step)
        emit(engine, clock, **emit_kw)
        engine.evaluate_due()


def quiet(engine, clock, seconds, step=30):
    for _ in range(int(seconds // step)):
        clock.advance(step)
        engine.evaluate_due()


def only_incident(store) -> Incident:
    rows = store.list_incidents()
    assert len(rows) == 1, [r.state for r in rows]
    return rows[0]


def actions(store, action):
    return [r for r in store.list_outbox() if r["action"] == action]


def set_ado(store, incident_id, ado_id):
    with store.transaction() as tx:
        inc = tx.get_incident(incident_id)
        inc.ado_id = ado_id
        tx.save_incident(inc)


# ----------------------------------------------------------------- identity & dedupe


def test_burst_of_identical_errors_is_one_incident_and_one_ticket(active_engine, store, clock):
    for n in range(1500):
        emit(active_engine, clock, pod=f"payments-api-6d4f8b7c9d-{n % 40:05d}")
    clock.advance(700)
    active_engine.evaluate_due()
    inc = only_incident(store)
    assert inc.observation_count == 1500
    assert inc.state == "ACTIVE"
    assert len(actions(store, "ado_create")) == 1
    assert actions(store, "ado_create")[0]["state"] == "pending"


def test_replicas_collapse_into_one_incident_with_every_pod_attached(engine, store, clock):
    for n in range(30):
        emit(engine, clock, pod=f"payments-api-6d4f8b7c9d-r{n:04d}")
    assert len(only_incident(store).affected_pods) == 30


def test_redelivered_signal_is_processed_once(engine, store, clock):
    event = make_event(clock)
    first = engine.ingest(event)
    again = engine.ingest(event)
    assert first.created and not first.duplicate
    assert again.duplicate
    assert only_incident(store).observation_count == 1


def test_different_failure_causes_stay_separate_incidents(engine, store, clock):
    emit(engine, clock, failure_family="oom")
    emit(engine, clock, failure_family="image_or_config", source_key="k8sengine-key-2")
    assert len(store.list_incidents()) == 2


def _alert(clock, family="restarts", **kw):
    return {"source": "alertmanager", "source_key": "am-1", "failure_family": family, "pod": "", **kw}


def test_a_generic_symptom_from_another_source_joins_the_live_incident_of_the_workload(active_engine, store, clock):
    emit(active_engine, clock, failure_family="oom")
    clock.advance(30)
    emit(active_engine, clock, **_alert(clock))
    emit(active_engine, clock, **_alert(clock, "alert:deploymentreplicasunavailable", source_key="am-2"))
    inc = only_incident(store)
    assert inc.failure_family == "oom" and set(inc.active_sources) == {"k8sengine-key-1", "am-1", "am-2"}
    assert inc.observation_count == 3
    tick(active_engine, clock, 660, failure_family="oom")
    assert len(actions(store, "ado_create")) == 1


def test_the_joined_incident_recovers_only_when_every_emitter_has_recovered(engine, store, clock):
    emit(engine, clock, failure_family="crashloop")
    emit(engine, clock, **_alert(clock))
    emit(engine, clock, kind="healthy", failure_family="crashloop")  # k8sengine recovers, the alert still fires
    inc = only_incident(store)
    assert inc.recovered_at is None and set(inc.active_sources) == {"am-1"}
    emit(engine, clock, kind="healthy", **_alert(clock))  # routed to the incident that tracks the alert
    inc = only_incident(store)
    assert inc.recovered_at is not None and inc.active_sources == {} and inc.state == "TRANSIENT_RESOLVED"  # a blip that never confirmed


def test_a_specific_cause_never_joins_another_incident(engine, store, clock):
    emit(engine, clock, failure_family="crashloop")
    emit(engine, clock, failure_family="oom", source_key="k8sengine-key-2")
    assert len(store.list_incidents()) == 2


def test_symptoms_of_another_workload_stay_separate(engine, store, clock):
    emit(engine, clock, failure_family="oom")
    emit(engine, clock, **_alert(clock, workload="orders-api"))
    assert len(store.list_incidents()) == 2


def test_a_lingering_alert_reopens_a_resolved_incident_instead_of_opening_a_second_one(active_engine, store, clock):
    emit(active_engine, clock, failure_family="crashloop")
    tick(active_engine, clock, 660, failure_family="crashloop")
    emit(active_engine, clock, kind="healthy", failure_family="crashloop")
    quiet(active_engine, clock, 1830)
    assert only_incident(store).state == "RESOLVED"
    clock.advance(60)
    emit(active_engine, clock, **_alert(clock))
    inc = only_incident(store)
    assert inc.state == "ACTIVE" and inc.reopen_count == 1


def test_once_the_episode_is_over_a_symptom_starts_a_new_incident(active_engine, store, clock):
    emit(active_engine, clock, failure_family="crashloop")
    emit(active_engine, clock, kind="healthy", failure_family="crashloop")
    quiet(active_engine, clock, 700)  # unconfirmed blip older than same_episode_seconds
    emit(active_engine, clock, **_alert(clock))
    assert len(store.list_incidents()) == 2


LEGACY = {
    "key": "abc123def4567890",
    "incident_id": "k8s-payments-api-1",
    "cluster": "eks-demo",
    "environment": "staging",
    "namespace": "payments",
    "workload": "payments-api",
    "summary": "Pod payments/payments-api is failing",
    "severity": "critical",
    "first_seen": "2026-08-01T10:00:00+00:00",
    "last_seen": "2026-08-01T12:00:00+00:00",
    "resolved_at": "2026-08-01T12:30:00+00:00",
    "occurrence_count": 14,
    "ado_id": "43958",
    "ado_url": "https://ado/43958",
    "root_causes": ["memory limit too low"],
    "recommendations": ["kubectl set resources deploy/payments-api -n payments --limits=memory=512Mi"],
    "resolution_reason": "Issue fixed by itself",
}


def test_legacy_history_is_imported_once_as_closed_incidents(engine, store, clock):
    assert engine.import_legacy([LEGACY, {"summary": "no key"}]) == {"imported": 1, "already_imported": 0, "skipped": 1}
    assert engine.import_legacy([LEGACY])["already_imported"] == 1
    inc = store.get_incident("LEG-abc123def4567890")
    assert (inc.state, inc.sev, inc.ado_id, inc.observation_count) == ("CLOSED", "SEV2", "43958", 14)
    assert inc.resolved_at.isoformat() == "2026-08-01T12:30:00+00:00" and inc.next_evaluation_at is None
    assert inc.findings["root_causes"] == ["memory limit too low"] and inc.findings["legacy"]["resolution_reason"] == "Issue fixed by itself"
    assert store.list_outbox() == [] and engine.evaluate_due() == 0


def test_imported_history_never_absorbs_or_blocks_a_live_incident(active_engine, store, clock):
    active_engine.import_legacy([LEGACY])
    emit(active_engine, clock, failure_family="crashloop")
    emit(active_engine, clock, **_alert(clock))
    live = [i for i in store.list_incidents() if i.state != "CLOSED"]
    assert len(live) == 1 and live[0].failure_family == "crashloop" and len(store.list_incidents()) == 2


def test_concurrent_ingest_of_one_fingerprint_yields_one_incident(engine, store, clock):
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(lambda _: emit(engine, clock), range(80)))
    assert only_incident(store).observation_count == 80


# ------------------------------------------------------------- transient / anti-flap


def test_short_blip_never_becomes_a_ticket(active_engine, store, clock):
    emit(active_engine, clock)
    clock.advance(30)
    emit(active_engine, clock)
    clock.advance(30)
    emit(active_engine, clock, kind="healthy")
    assert only_incident(store).state == "TRANSIENT_RESOLVED"
    quiet(active_engine, clock, 3600)
    assert not actions(store, "ado_create")
    assert only_incident(store).state == "TRANSIENT_RESOLVED"


def test_unconfirmed_blip_that_returns_quickly_is_the_same_episode(engine, store, clock):
    emit(engine, clock)
    clock.advance(60)
    emit(engine, clock, kind="healthy")
    clock.advance(300)
    result = emit(engine, clock)
    inc = only_incident(store)
    assert not result.created
    assert inc.state == "OBSERVED"
    assert inc.flap_count == 1
    assert inc.episode == 1


def test_blueprint_flap_example_stays_one_episode_with_one_ticket(active_engine, store, clock):
    tick(active_engine, clock, 660, step=30, **{})
    assert only_incident(store).state == "ACTIVE"
    emit(active_engine, clock, kind="healthy")
    assert only_incident(store).state == "VERIFYING"

    quiet(active_engine, clock, 240)
    emit(active_engine, clock)  # relapse before the stability window elapsed
    inc = only_incident(store)
    assert (inc.state, inc.flap_count, inc.episode) == ("ACTIVE", 1, 1)

    clock.advance(30)
    emit(active_engine, clock, kind="healthy")
    quiet(active_engine, clock, 1800)
    inc = only_incident(store)
    assert inc.state == "RESOLVED"
    assert len(actions(store, "ado_create")) == 1
    assert len(actions(store, "ado_resolve")) == 1


def test_relapse_inside_reopen_window_reopens_same_ticket(active_engine, store, clock):
    tick(active_engine, clock, 660, step=30, **{})
    emit(active_engine, clock, kind="healthy")
    quiet(active_engine, clock, 1830)
    assert only_incident(store).state == "RESOLVED"

    clock.advance(70)
    emit(active_engine, clock)
    inc = only_incident(store)
    assert (inc.state, inc.reopen_count, inc.ado_closed) == ("ACTIVE", 1, False)
    assert len(actions(store, "ado_reopen")) == 1

    emit(active_engine, clock, kind="healthy")
    quiet(active_engine, clock, 1830)
    assert {r["idempotency_key"].split(":", 1)[1] for r in actions(store, "ado_resolve")} == {"resolve:0", "resolve:1"}
    assert len(actions(store, "ado_create")) == 1


def test_recurrence_after_close_is_a_new_episode_linked_to_the_old_ticket(active_engine, store, clock):
    tick(active_engine, clock, 660, step=30, **{})
    first = only_incident(store)
    set_ado(store, first.id, "1234")
    emit(active_engine, clock, kind="healthy")
    quiet(active_engine, clock, 1830 + 3700)
    assert store.get_incident(first.id).state == "CLOSED"

    emit(active_engine, clock)
    tick(active_engine, clock, 660, step=30, **{})
    incidents = {i.episode: i for i in store.list_incidents()}
    assert set(incidents) == {1, 2}
    assert incidents[2].id != first.id
    creates = actions(store, "ado_create")
    assert len(creates) == 2
    assert creates[1]["payload"]["related_ado_ids"] == ["1234"]
    assert creates[1]["payload"]["episode"] == 2


def test_fifth_episode_in_a_day_is_promoted_to_a_ticket(active_engine, store, clock):
    for _ in range(4):
        emit(active_engine, clock)
        clock.advance(30)
        emit(active_engine, clock)
        clock.advance(30)
        emit(active_engine, clock, kind="healthy")
        clock.advance(700)
    emit(active_engine, clock)
    clock.advance(30)
    emit(active_engine, clock)
    clock.advance(30)
    active_engine.evaluate_due()

    episodes = sorted(store.list_incidents(), key=lambda i: i.episode)
    assert [e.promoted for e in episodes] == [False, False, False, False, True]
    assert episodes[-1].state == "ACTIVE"
    creates = actions(store, "ado_create")
    assert [c["payload"]["episode"] for c in creates] == [5]


_SCAN_JOB = dict(
    namespace="trivy-system", workload="scan-vulnerabilityreport", pod="scan-vulnerabilityreport-7f7f4c8b47-aaaaa",
    failure_family="crashloop", severity="critical",
)


def test_a_failing_trivy_scan_job_is_confirmed_but_never_ticketed_by_itself(active_engine, store, clock):
    tick(active_engine, clock, 3600, **_SCAN_JOB)
    inc = only_incident(store)
    assert inc.sev == "SEV4" and inc.state == "CANDIDATE" and not actions(store, "ado_create")


def test_a_scan_job_failure_returning_hours_later_reopens_the_same_incident(active_engine, store, clock):
    tick(active_engine, clock, 700, **_SCAN_JOB)
    emit(active_engine, clock, kind="healthy", **_SCAN_JOB)
    quiet(active_engine, clock, 1830)
    assert only_incident(store).state == "RESOLVED"
    quiet(active_engine, clock, 3 * 3600)  # past the default one-hour reopen window, inside the six-hour one
    emit(active_engine, clock, **_SCAN_JOB)
    inc = only_incident(store)
    assert (inc.episode, inc.reopen_count) == (1, 1)


# ------------------------------------------------------------------ source handling


def test_incident_recovers_only_when_every_source_has_recovered(engine, store, clock):
    emit(engine, clock)
    emit(engine, clock, source="alertmanager", source_key="am-fp-1")
    clock.advance(30)
    emit(engine, clock, kind="healthy", source="alertmanager", source_key="am-fp-1")
    assert only_incident(store).state == "OBSERVED"
    clock.advance(30)
    emit(engine, clock, kind="healthy")
    assert only_incident(store).state == "TRANSIENT_RESOLVED"


def test_out_of_order_recovery_does_not_close_the_incident(engine, store, clock):
    later = clock.advance(100)
    emit(engine, clock, event_time=later)
    engine.ingest(make_event(clock, kind="healthy", event_time=T0))  # older than the latest unhealthy signal
    assert only_incident(store).state == "OBSERVED"
    emit(engine, clock, kind="healthy")
    assert only_incident(store).state == "TRANSIENT_RESOLVED"


def test_silent_source_is_treated_as_recovered_after_the_stale_window(active_engine, store, clock):
    emit(active_engine, clock)
    quiet(active_engine, clock, 1000)
    assert only_incident(store).state == "TRANSIENT_RESOLVED"
    assert not actions(store, "ado_create")


def test_reconcile_refreshes_listed_keys_and_recovers_missing_ones(engine, store, clock):
    emit(engine, clock)
    emit(engine, clock, source_key="k8sengine-key-2", workload="orders-api", pod="orders-api-6d4f8b7c9d-aaaaa")
    quiet(engine, clock, 600)
    out = engine.reconcile("k8sengine", "eks-demo", {"k8sengine-key-1"})
    assert out == {"refreshed": 1, "recovered": 1}
    by_workload = {i.workload: i.state for i in store.list_incidents()}
    assert by_workload == {"payments-api": "OBSERVED", "orders-api": "TRANSIENT_RESOLVED"}
    quiet(engine, clock, 600)  # the refresh moved the stale deadline, so the listed incident is still alive
    engine.reconcile("k8sengine", "eks-demo", {"k8sengine-key-1"})
    quiet(engine, clock, 600)
    assert {i.workload: i.state for i in store.list_incidents()}["payments-api"] != "TRANSIENT_RESOLVED"


# ---------------------------------------------------------------- policy & outbox


def test_critical_severity_gets_a_ticket_sooner_than_warning(active_engine, store, clock):
    tick(active_engine, clock, 210, step=30, severity="critical")
    inc = only_incident(store)
    assert (inc.sev, inc.state) == ("SEV2", "ACTIVE")
    assert len(actions(store, "ado_create")) == 1


def test_info_severity_is_never_ticketed_on_its_own(active_engine, store, clock):
    tick(active_engine, clock, 3600, step=60, severity="info")
    assert only_incident(store).state == "CANDIDATE"
    assert not actions(store, "ado_create")


def test_escalation_after_ticketing_adds_one_comment(active_engine, store, clock):
    tick(active_engine, clock, 660, step=30, **{})
    emit(active_engine, clock, severity="critical")
    emit(active_engine, clock, severity="critical")
    inc = only_incident(store)
    assert inc.sev == "SEV2"
    comments = actions(store, "ado_comment")
    assert [c["idempotency_key"].rsplit(":", 1)[1] for c in comments] == ["SEV2"]


def test_heartbeat_comments_follow_the_severity_interval(active_engine, store, clock):
    tick(active_engine, clock, 10800, step=60, **{})
    heartbeats = [c for c in actions(store, "ado_comment") if c["payload"]["kind"] == "heartbeat"]
    assert 4 <= len(heartbeats) <= 6
    assert len({h["idempotency_key"] for h in heartbeats}) == len(heartbeats)


def test_shadow_mode_records_decisions_without_making_them_deliverable(engine, store, clock):
    tick(engine, clock, 660, step=30, **{})
    rows = store.list_outbox()
    assert {r["action"] for r in rows} == {"investigate", "ado_create"}
    assert {r["state"] for r in rows} == {"shadow"}


def test_ticket_payload_has_a_deterministic_title_and_no_secrets(active_engine, store, clock):
    tick(active_engine, clock, 660, step=30, summary="login failed password=hunter2 for user@example.com")
    payload = actions(store, "ado_create")[0]["payload"]
    assert payload["title"] == "[SEV3][staging][payments/payments-api] OOMKilled - memory limit exceeded"
    assert "hunter2" not in payload["summary"]
    assert "user@example.com" not in payload["summary"]


def test_outbox_enqueue_is_idempotent(engine, store, clock):
    emit(engine, clock)
    inc = only_incident(store)
    with store.transaction() as tx:
        assert tx.enqueue_outbox(inc.id, "ado_comment", "k1", {}, "shadow", clock())
        assert not tx.enqueue_outbox(inc.id, "ado_comment", "k1", {}, "shadow", clock())


def test_every_transition_is_recorded_in_history(engine, store, clock):
    tick(engine, clock, 660, step=30, **{})
    inc = only_incident(store)
    steps = [(e["evidence"]["from"], e["evidence"]["to"]) for e in store.incident_events(inc.id) if e["kind"] == "state_changed"]
    assert steps == [("OBSERVED", "CANDIDATE"), ("CANDIDATE", "ACTIVE")]
