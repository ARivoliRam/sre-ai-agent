import pytest
from test_engine import actions, emit, only_incident, quiet, tick

from engine.ado import DeliveryError
from engine.core import Engine
from engine.outbox import OutboxWorker, WorkerSettings, reconcile_tickets


class FakeAdo:
    resolved_state = "Done"
    reopened_state = "Approved"

    def __init__(self):
        self.items = {}
        self.calls = []
        self.failures = []

    def _maybe_fail(self, name):
        self.calls.append(name)
        if self.failures:
            raise self.failures.pop(0)

    def find_by_tag(self, tag):
        self._maybe_fail("find_by_tag")
        for ado_id, item in self.items.items():
            if tag in item["tags"]:
                return {"id": ado_id, "url": f"https://ado/{ado_id}", "state": item["state"]}
        return None

    def create_bug(self, *, title, description, tags, severity):
        self._maybe_fail("create_bug")
        ado_id = str(1000 + len(self.items))
        self.items[ado_id] = {"title": title, "description": description, "tags": tags, "severity": severity, "state": "New", "comments": [], "related": []}
        return {"id": ado_id, "url": f"https://ado/{ado_id}", "state": "New"}

    def create_pbi(self, *, title, description, tags):
        self._maybe_fail("create_pbi")
        ado_id = str(1000 + len(self.items))
        self.items[ado_id] = {"type": "PBI", "title": title, "description": description, "tags": tags, "severity": None, "state": "New", "comments": [], "related": [], "children": []}
        return {"id": ado_id, "url": f"https://ado/{ado_id}", "state": "New"}

    def create_task(self, *, parent_id, title, description, tags):
        self._maybe_fail("create_task")
        ado_id = str(1000 + len(self.items))
        self.items[ado_id] = {"type": "Task", "parent": parent_id, "title": title, "description": description, "tags": tags, "severity": None, "state": "To Do", "comments": [], "related": []}
        self.items[parent_id].setdefault("children", []).append(ado_id)
        return {"id": ado_id, "url": f"https://ado/{ado_id}", "state": "To Do"}

    def set_task_state(self, ado_id, state_key, text):
        self._maybe_fail("set_task_state")
        state = {"open": "To Do", "active": "In Progress", "done": "Done"}[state_key]
        self.items[ado_id]["state"] = state
        self.items[ado_id]["comments"].append(text)
        return state

    def comment(self, ado_id, text):
        self._maybe_fail("comment")
        self.items[ado_id]["comments"].append(text)

    def set_state(self, ado_id, state, text, *, resolution=True):
        self._maybe_fail("set_state")
        self.items[ado_id]["state"] = state
        self.items[ado_id]["comments"].append(text)

    def add_related(self, ado_id, other):
        self._maybe_fail("add_related")
        self.items[ado_id]["related"].append(other)

    def get_items(self, ids):
        return {i: {"state": self.items[i]["state"], "title": self.items[i]["title"], "assignee": self.items[i].get("assignee")} for i in ids if i in self.items}


class FakeStrands:
    def __init__(self, findings=None):
        self.findings = findings or {"root_causes": ["memory limit too low"], "recommendations": ["kubectl set resources deploy/api"], "confidence": "high"}
        self.calls = []
        self.error = None
        self.during = None  # runs while the analysis is "thinking"

    def investigate(self, payload):
        self.calls.append(payload)
        if self.during:
            self.during()
        if self.error:
            raise self.error
        return dict(self.findings)


@pytest.fixture
def ado():
    return FakeAdo()


@pytest.fixture
def strands():
    return FakeStrands()


@pytest.fixture
def worker(store, clock, ado, strands):
    return OutboxWorker(store, ado=ado, strands=strands, clock=clock, settings=WorkerSettings(max_attempts=3))


def outbox_state(store, action):
    return [r["state"] for r in actions(store, action)]


def drain(worker, clock, rounds=3):
    for _ in range(rounds):
        worker.run_once("ai")
        worker.run_once("ado")
        clock.advance(1)


# ------------------------------------------------------------------ ticket delivery


def test_ticket_is_created_once_tagged_and_recorded(active_engine, store, clock, ado, worker):
    tick(active_engine, clock, 660)
    assert worker.run_once("ado") == 1
    inc = only_incident(store)
    [bug] = ado.items.values()
    assert inc.ado_id == "1000" and inc.ado_state == "New" and inc.ado_url == "https://ado/1000"
    assert bug["tags"] == ["sre-incident", inc.id] and bug["severity"] == "3 - Medium"
    assert bug["title"] == "[SEV3][staging][payments/payments-api] OOMKilled - memory limit exceeded"
    assert outbox_state(store, "ado_create") == ["sent"]
    assert worker.run_once("ado") == 0 and len(ado.items) == 1


def test_creation_adopts_a_ticket_that_already_carries_the_incident_tag(active_engine, store, clock, ado, worker):
    tick(active_engine, clock, 660)
    inc = only_incident(store)
    ado.items["777"] = {"title": "x", "description": "", "tags": ["sre-incident", inc.id], "severity": None, "state": "New", "comments": [], "related": []}
    worker.run_once("ado")
    assert only_incident(store).ado_id == "777" and "create_bug" not in ado.calls


def test_failed_delivery_backs_off_then_succeeds(active_engine, store, clock, ado, worker):
    tick(active_engine, clock, 660)
    ado.failures = [DeliveryError("503 from ADO", status=503)]
    assert worker.run_once("ado") == 1
    assert outbox_state(store, "ado_create") == ["failed"]
    assert worker.run_once("ado") == 0  # still backing off
    clock.advance(31)
    assert worker.run_once("ado") == 1
    assert outbox_state(store, "ado_create") == ["sent"] and len(ado.items) == 1


def test_an_uncertain_write_waits_out_the_search_index_before_retrying(active_engine, store, clock, ado, worker):
    tick(active_engine, clock, 660)
    ado.failures = [DeliveryError("timeout after send", uncertain=True)]
    worker.run_once("ado")
    clock.advance(31)
    assert worker.run_once("ado") == 0
    clock.advance(100)
    assert worker.run_once("ado") == 1


def test_non_retriable_error_is_dead_and_blocks_nothing_but_later_updates_die_too(active_engine, store, clock, ado, worker):
    tick(active_engine, clock, 660)
    ado.failures = [DeliveryError("400 bad field", status=400, retriable=False)]
    worker.run_once("ado")
    assert outbox_state(store, "ado_create") == ["dead"]
    tick(active_engine, clock, 1800)
    worker.run_once("ado")
    assert set(outbox_state(store, "ado_comment")) == {"dead"}
    assert not ado.items


def test_a_row_dies_after_the_attempt_limit(active_engine, store, clock, ado, worker):
    tick(active_engine, clock, 660)
    ado.failures = [DeliveryError("503", status=503)] * 3
    for _ in range(3):
        worker.run_once("ado")
        clock.advance(200)
    assert outbox_state(store, "ado_create") == ["dead"]
    assert actions(store, "ado_create")[0]["attempts"] == 3


def test_rows_of_one_incident_are_delivered_in_order(active_engine, store, clock, ado, worker):
    tick(active_engine, clock, 660)
    emit(active_engine, clock, severity="critical")  # enqueues a severity comment behind the create
    ado.failures = [DeliveryError("503", status=503)]
    worker.run_once("ado")
    assert ado.calls.count("comment") == 0 and outbox_state(store, "ado_comment") == ["pending"]
    clock.advance(31)
    worker.run_once("ado")
    assert ado.calls.index("create_bug") < ado.calls.index("comment")


def test_resolution_and_reopening_move_the_ticket_between_states(active_engine, store, clock, ado, worker):
    tick(active_engine, clock, 660)
    worker.run_once("ado")
    emit(active_engine, clock, kind="healthy")
    quiet(active_engine, clock, 1830)
    worker.run_once("ado")
    [bug] = ado.items.values()
    assert bug["state"] == "Done" and "does not prove a fix" in bug["comments"][-1]
    assert only_incident(store).ado_state == "Done"

    clock.advance(70)
    emit(active_engine, clock)
    worker.run_once("ado")
    assert bug["state"] == "Approved" and "Reopened" in bug["comments"][-1]
    assert len(ado.items) == 1


def test_recurrence_ticket_is_linked_to_the_previous_one(active_engine, store, clock, ado, worker):
    tick(active_engine, clock, 660)
    worker.run_once("ado")
    emit(active_engine, clock, kind="healthy")
    quiet(active_engine, clock, 1830 + 3700)
    emit(active_engine, clock)
    tick(active_engine, clock, 660)
    for _ in range(5):
        worker.run_once("ado")
        clock.advance(1)
    assert len(ado.items) == 2
    assert ado.items["1001"]["related"] == ["1000"]


# ------------------------------------------------------------------ investigations


def test_confirmation_requests_one_analysis_and_findings_reach_the_ticket(active_engine, store, clock, ado, strands, worker):
    tick(active_engine, clock, 400)  # confirmed, ticket not yet due
    assert worker.run_once("ai") == 1
    assert only_incident(store).findings["root_causes"] == ["memory limit too low"]
    tick(active_engine, clock, 300)
    worker.run_once("ado")
    [bug] = ado.items.values()
    assert "memory limit too low" in bug["description"] and "hypotheses, not confirmed facts" in bug["description"]
    assert strands.calls[0]["incident_id"] == only_incident(store).id and strands.calls[0]["failure_family"] == "oom"


def test_late_findings_become_a_comment_on_an_existing_ticket(active_engine, store, clock, ado, strands, worker):
    tick(active_engine, clock, 660)
    worker.run_once("ado")
    worker.run_once("ai")
    worker.run_once("ado")
    [bug] = ado.items.values()
    assert any("memory limit too low" in c for c in bug["comments"])


def test_a_ticket_created_while_the_analysis_runs_still_gets_the_findings(active_engine, store, clock, ado, strands, worker):
    tick(active_engine, clock, 400)  # confirmed, analysis queued, ticket not requested yet

    def ticket_falls_due_meanwhile():
        tick(active_engine, clock, 300)
        worker.run_once("ado")

    strands.during = ticket_falls_due_meanwhile
    assert worker.run_once("ai") == 1
    strands.during = None
    worker.run_once("ado")
    [bug] = ado.items.values()
    assert "memory limit too low" not in bug["description"]  # it was created before the findings existed
    assert any("memory limit too low" in c for c in bug["comments"])


def test_failed_analysis_is_retried_and_never_blocks_ticketing(active_engine, store, clock, ado, strands, worker):
    strands.error = DeliveryError("strands down", status=503)
    tick(active_engine, clock, 660)
    worker.run_once("ai")
    worker.run_once("ado")
    assert outbox_state(store, "investigate") == ["failed"] and len(ado.items) == 1
    strands.error = None
    clock.advance(31)
    worker.run_once("ai")
    assert outbox_state(store, "investigate") == ["sent"]


def test_unparseable_analysis_is_not_stored(active_engine, store, clock, strands, worker):
    strands.findings = {"root_causes": ["Unable to parse model output"]}
    tick(active_engine, clock, 400)
    worker.run_once("ai")
    assert only_incident(store).findings == {} and outbox_state(store, "investigate") == ["failed"]


def test_stable_evidence_is_analysed_once(active_engine, store, clock):
    tick(active_engine, clock, 3600)
    assert len(actions(store, "investigate")) == 1


def test_a_jump_in_scope_triggers_one_more_analysis_after_the_minimum_interval(active_engine, store, clock):
    tick(active_engine, clock, 400)
    for n in range(8):
        emit(active_engine, clock, pod=f"payments-api-6d4f8b7c9d-n{n:04d}")
    tick(active_engine, clock, 200)
    assert len(actions(store, "investigate")) == 1  # too soon after the first analysis
    tick(active_engine, clock, 660)
    assert len(actions(store, "investigate")) == 2
    tick(active_engine, clock, 3600)
    assert len(actions(store, "investigate")) == 2


def test_analysis_budget_is_capped_per_incident(store, policy, clock):
    policy._raw["investigation"]["max_per_incident"] = 1
    policy._cache.clear()
    engine = Engine(store, policy, mode="active", clock=clock)
    tick(engine, clock, 400)
    for n in range(8):
        emit(engine, clock, pod=f"payments-api-6d4f8b7c9d-n{n:04d}")
    tick(engine, clock, 2000)
    assert len(actions(store, "investigate")) == 1


def _analysed_then_closed(active_engine, store, clock, worker):
    tick(active_engine, clock, 400)
    worker.run_once("ai")
    emit(active_engine, clock, kind="healthy")
    quiet(active_engine, clock, 1830 + 3700)
    [first] = store.list_incidents()
    assert first.state == "CLOSED" and first.findings["root_causes"] == ["memory limit too low"]
    return first


def _episodes(store):
    return sorted(store.list_incidents(), key=lambda i: i.episode)


def test_a_recurrence_reuses_the_findings_instead_of_asking_again(active_engine, store, clock, ado, strands, worker):
    first = _analysed_then_closed(active_engine, store, clock, worker)
    emit(active_engine, clock)
    tick(active_engine, clock, 660)
    _, second = _episodes(store)
    assert second.findings["root_causes"] == ["memory limit too low"] and second.findings["reused_from"] == first.id
    assert second.investigation_count == first.investigation_count and second.last_investigated_at == first.last_investigated_at
    assert len(actions(store, "investigate")) == 1 and len(strands.calls) == 1
    assert "findings_reused" in {e["kind"] for e in store.incident_events(second.id)}

    worker.run_once("ado")
    [bug] = ado.items.values()
    assert "memory limit too low" in bug["description"] and f"Carried over from the analysis of {first.id}" in bug["description"]


def test_findings_outside_the_reuse_window_are_not_reused(active_engine, store, clock, strands, worker):
    _analysed_then_closed(active_engine, store, clock, worker)
    quiet(active_engine, clock, 22000)
    emit(active_engine, clock)
    tick(active_engine, clock, 400)
    _, second = _episodes(store)
    assert "reused_from" not in second.findings and len(actions(store, "investigate")) == 2


def test_reused_findings_still_count_against_the_budget(store, policy, clock, strands):
    policy._raw["investigation"]["max_per_incident"] = 1
    policy._cache.clear()
    engine = Engine(store, policy, mode="active", clock=clock)
    worker = OutboxWorker(store, ado=FakeAdo(), strands=strands, clock=clock, settings=WorkerSettings(max_attempts=3))
    _analysed_then_closed(engine, store, clock, worker)
    emit(engine, clock)
    tick(engine, clock, 400)
    for n in range(8):
        emit(engine, clock, pod=f"payments-api-6d4f8b7c9d-n{n:04d}")
    tick(engine, clock, 2000)
    assert len(actions(store, "investigate")) == 1


def test_a_recurrence_with_new_evidence_is_analysed_again(active_engine, store, clock, strands, worker):
    _analysed_then_closed(active_engine, store, clock, worker)
    emit(active_engine, clock)
    tick(active_engine, clock, 400)
    assert len(actions(store, "investigate")) == 1
    for n in range(8):
        emit(active_engine, clock, pod=f"payments-api-6d4f8b7c9d-n{n:04d}")
    tick(active_engine, clock, 60)
    assert len(actions(store, "investigate")) == 2


# --------------------------------------------------------------------- reconciler

COMPLETED = frozenset({"Done", "Removed"})


def reconcile(store, ado, clock):
    return reconcile_tickets(store, ado, completed_states=COMPLETED, clock=clock)


def test_manual_close_in_ado_stops_further_comments(active_engine, store, clock, ado, worker):
    tick(active_engine, clock, 660)
    worker.run_once("ado")
    ado.items["1000"]["state"] = "Done"
    reconcile(store, ado, clock)
    inc = only_incident(store)
    assert inc.ado_closed and inc.ado_state == "Done"
    kinds = [e["kind"] for e in store.incident_events(inc.id)]
    assert "ado_manually_closed" in kinds
    before = len(actions(store, "ado_comment"))
    tick(active_engine, clock, 7200)
    assert len(actions(store, "ado_comment")) == before


def test_manual_reopen_resumes_updates_and_assignee_becomes_owner(active_engine, store, clock, ado, worker):
    tick(active_engine, clock, 660)
    worker.run_once("ado")
    ado.items["1000"]["state"] = "Done"
    reconcile(store, ado, clock)
    ado.items["1000"].update(state="Committed", assignee="Ada Lovelace")
    reconcile(store, ado, clock)
    inc = only_incident(store)
    assert not inc.ado_closed and inc.owner == "Ada Lovelace"
    assert "ado_manually_reopened" in [e["kind"] for e in store.incident_events(inc.id)]


def test_engine_made_state_changes_are_not_mistaken_for_manual_edits(active_engine, store, clock, ado, worker):
    tick(active_engine, clock, 660)
    worker.run_once("ado")
    emit(active_engine, clock, kind="healthy")
    quiet(active_engine, clock, 1830)
    worker.run_once("ado")
    reconcile(store, ado, clock)
    kinds = [e["kind"] for e in store.incident_events(only_incident(store).id)]
    assert "ado_manually_closed" not in kinds


# --------------------------------------------------- adoption, manual tickets, activation


def test_adopted_legacy_ticket_is_managed_and_never_duplicated(active_engine, store, clock, ado, worker):
    emit(active_engine, clock, legacy_key="legacy-1")
    out = active_engine.adopt_tickets([{"legacy_key": "legacy-1", "ado_id": "555", "ado_url": "https://ado/555"}, {"legacy_key": "ghost", "ado_id": "9"}])
    assert out["adopted"] == 1 and out["unmatched"] == ["ghost"]
    tick(active_engine, clock, 660, legacy_key="legacy-1")
    worker.run_once("ado")
    assert not ado.items
    inc = only_incident(store)
    assert inc.ado_id == "555" and active_engine.adopt_tickets([{"legacy_key": "legacy-1", "ado_id": "555"}])["already_ticketed"] == 1


def test_manual_ticket_request_goes_through_the_same_outbox(active_engine, store, clock, ado, worker):
    emit(active_engine, clock, legacy_key="legacy-2")
    assert active_engine.request_ticket(legacy_key="nope") is None
    assert active_engine.request_ticket(legacy_key="legacy-2")["status"] == "requested"
    worker.run_once("ado")
    assert len(ado.items) == 1 and only_incident(store).ado_id == "1000"
    assert active_engine.request_ticket(legacy_key="legacy-2")["status"] == "exists"


def test_ticket_map_returns_the_ticket_for_each_legacy_key(active_engine, store, clock, ado, worker):
    emit(active_engine, clock, legacy_key="legacy-3")
    active_engine.request_ticket(legacy_key="legacy-3")
    worker.run_once("ado")
    assert store.ticket_map(["legacy-3", "other"]) == {
        "legacy-3": {"incident_id": only_incident(store).id, "ado_id": "1000", "ado_url": "https://ado/1000", "ado_state": "New", "state": "OBSERVED"}
    }


def test_switching_to_active_retires_shadow_decisions_and_tickets_what_is_already_active(store, policy, clock, ado, strands):
    shadow = Engine(store, policy, mode="shadow", clock=clock)
    assert shadow.sync_mode() == {"activated": False}
    tick(shadow, clock, 660)
    assert {r["state"] for r in store.list_outbox()} == {"shadow"}

    active = Engine(store, policy, mode="active", clock=clock)
    result = active.sync_mode()
    assert result == {"activated": True, "superseded": 2, "ticket_requests": 1}
    assert active.sync_mode() == {"activated": False}
    assert only_incident(store).last_evidence_hash is None
    assert "superseded" in outbox_state(store, "ado_create") and "pending" in outbox_state(store, "ado_create")

    worker = OutboxWorker(store, ado=ado, strands=strands, clock=clock)
    tick(active, clock, 60)
    worker.run_once("ado")
    assert len(ado.items) == 1 and only_incident(store).ado_id == "1000"
    assert len(actions(store, "investigate")) == 2  # one superseded shadow decision, one fresh pending one
    assert any(r["state"] == "pending" for r in actions(store, "investigate"))


def test_reverting_to_shadow_lets_a_later_activation_run_again(store, policy, clock):
    assert Engine(store, policy, mode="active", clock=clock).sync_mode()["activated"]
    Engine(store, policy, mode="shadow", clock=clock).sync_mode()
    assert Engine(store, policy, mode="active", clock=clock).sync_mode()["activated"]


def test_a_disabled_group_attempts_nothing(store, clock):
    idle = OutboxWorker(store, clock=clock)
    assert idle.run_once("ado") == 0 and idle.run_once("ai") == 0


def test_two_workers_never_deliver_the_same_row(active_engine, store, clock, ado, strands):
    tick(active_engine, clock, 660)
    first = OutboxWorker(store, ado=ado, strands=strands, clock=clock)
    second = OutboxWorker(store, ado=ado, strands=strands, clock=clock)
    assert first.run_once("ado") + second.run_once("ado") == 1
    assert len(ado.items) == 1


def test_a_crash_between_delivery_and_completion_is_healed_by_the_lease(active_engine, store, clock, ado, strands):
    tick(active_engine, clock, 660)
    with store.transaction() as tx:  # lease taken, then the process dies before finishing the row
        tx.claim_outbox(clock(), ("ado_create",), 120)
    worker = OutboxWorker(store, ado=ado, strands=strands, clock=clock)
    assert worker.run_once("ado") == 0
    clock.advance(121)
    assert worker.run_once("ado") == 1
    assert outbox_state(store, "ado_create") == ["sent"]
