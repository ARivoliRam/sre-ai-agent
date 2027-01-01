"""Per-call Bedrock timing: a retried attempt is reported with its reason, a finished call with its time to response."""

import time
from types import SimpleNamespace

import pytest
from botocore.exceptions import ReadTimeoutError

from sre_agents import telemetry as telemetry_module
from sre_agents.bedrock_timing import instrument
from sre_agents.telemetry import Telemetry


class Recorder(Telemetry):
    def __init__(self):
        self.calls, self.failures = [], []

    def bedrock_call(self, *, seconds, attempts):
        self.calls.append((seconds, attempts))

    def bedrock_attempt_failed(self, *, reason):
        self.failures.append(reason)


class Events:
    """Keeps the handlers instrument() registers, so a test can fire them without botocore's own handlers."""

    def __init__(self):
        self.handlers = {}
        self.first = set()

    def register(self, name, handler):
        self.handlers[name.split(".")[0]] = handler

    def register_first(self, name, handler):
        self.handlers[name.split(".")[0]] = handler
        self.first.add(name.split(".")[0])


@pytest.fixture
def hooked():
    recorder = Recorder()
    telemetry_module.set_telemetry(recorder)
    events = Events()
    instrument(SimpleNamespace(meta=SimpleNamespace(events=events)))
    yield events, recorder
    telemetry_module.set_telemetry(Telemetry())


def test_a_timed_out_attempt_is_reported_with_its_reason_and_the_call_with_its_attempts(hooked, capsys):
    events, recorder = hooked
    context = {}
    events.handlers["before-call"](model=None, params={}, request_signer=None, context=context)
    time.sleep(0.05)
    events.handlers["needs-retry"](
        response=None, endpoint=None, operation=None, attempts=1,
        caught_exception=ReadTimeoutError(endpoint_url="https://bedrock"), request_dict={"context": context},
    )
    context["retries"] = {"attempt": 2}
    events.handlers["after-call"](http_response=None, parsed={}, model=None, context=context)

    assert recorder.failures == ["ReadTimeoutError"]
    assert recorder.calls[0][1] == 2 and recorder.calls[0][0] >= 0.05
    assert '"type": "bedrock_attempt_failed"' in capsys.readouterr().out


def test_the_retry_hook_runs_before_botocores_own_or_a_retried_attempt_would_never_reach_it(hooked):
    events, _ = hooked
    assert "needs-retry" in events.first and "before-call" in events.first


def test_an_attempt_that_succeeded_is_not_reported_as_a_failure(hooked):
    events, recorder = hooked
    context = {}
    events.handlers["before-call"](model=None, params={}, request_signer=None, context=context)
    events.handlers["needs-retry"](
        response=(None, {"ResponseMetadata": {"HTTPStatusCode": 200}}), endpoint=None, operation=None, attempts=1,
        caught_exception=None, request_dict={"context": context},
    )
    events.handlers["after-call"](http_response=None, parsed={}, model=None, context=context)
    assert recorder.failures == [] and recorder.calls[0][1] == 1


def test_an_error_response_is_reported_by_its_code(hooked):
    events, recorder = hooked
    events.handlers["needs-retry"](
        response=(None, {"Error": {"Code": "ThrottlingException"}}), endpoint=None, operation=None, attempts=1,
        caught_exception=None, request_dict={"context": {}},
    )
    assert recorder.failures == ["ThrottlingException"]


def test_the_time_since_the_last_finished_call_is_recorded_as_idle_time(hooked):
    events, _ = hooked
    first, second = {}, {}
    events.handlers["before-call"](model=None, params={}, request_signer=None, context=first)
    events.handlers["after-call"](http_response=None, parsed={}, model=None, context=first)
    time.sleep(0.05)
    events.handlers["before-call"](model=None, params={}, request_signer=None, context=second)
    assert first["sre_call_started"][1] is None and second["sre_call_started"][1] >= 0.05
