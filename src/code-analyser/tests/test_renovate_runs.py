from __future__ import annotations

import asyncio
import json
import urllib.parse
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient
from test_mcp import call
from test_updates import build, tf_remote  # noqa: F401  (fixtures)

from analyser.config import Settings
from analyser.kube import KubeClient, KubeError
from analyser.mcp_server import build_mcp
from analyser import renovate_results
from analyser.renovate_runs import MANUAL, MODE, REPOSITORY, RenovateRuns, next_run, redact

NOW = datetime(2026, 11, 9, 4, 0, tzinfo=timezone.utc)  # a Monday
NS = "sre-agent"
CRON = {
    "metadata": {"name": "renovate", "uid": "cron-uid"},
    "spec": {
        "schedule": "0 5 * * 1-5", "timeZone": "Etc/UTC", "suspend": False,
        "jobTemplate": {
            "metadata": {"labels": {"app": "renovate"}},
            "spec": {"backoffLimit": 0, "template": {"spec": {"restartPolicy": "Never", "containers": [{"name": "renovate", "image": "renovate:1"}]}}},
        },
    },
    "status": {"lastScheduleTime": "2026-11-06T05:00:00Z", "lastSuccessfulTime": "2026-11-05T05:12:30Z"},
}


def job(name, created, *, state="succeeded", manual=False, owner="renovate", finished=None):
    status: dict = {"startTime": created}
    if state == "succeeded":
        status |= {"succeeded": 1, "completionTime": finished, "conditions": [{"type": "Complete", "status": "True", "lastTransitionTime": finished}]}
    elif state == "failed":
        status |= {"failed": 1, "conditions": [{"type": "Failed", "status": "True", "reason": "BackoffLimitExceeded", "message": "Job has reached the specified backoff limit", "lastTransitionTime": finished}]}
    elif state == "running":
        status["active"] = 1
    meta = {"name": name, "creationTimestamp": created, "annotations": {MANUAL: "manual"} if manual else {}, "ownerReferences": [{"kind": "CronJob", "name": owner, "uid": "cron-uid"}]}
    return {"metadata": meta, "status": status}


HISTORY = [
    job("renovate-29002", "2026-11-06T05:00:00Z", state="failed", finished="2026-11-06T05:30:00Z"),
    job("renovate-manual-1", "2026-11-05T10:00:00Z", manual=True, finished="2026-11-05T10:08:00Z"),
    job("renovate-29001", "2026-11-05T05:00:00Z", finished="2026-11-05T05:12:30Z"),
    job("other-job", "2026-11-06T06:00:00Z", owner="something-else", finished="2026-11-06T06:01:00Z"),
]
PAT = "a" * 52


class FakeKube:
    def __init__(self, cron=CRON, jobs=HISTORY):
        self.cron, self.jobs = cron, list(jobs)
        self.pods: dict[str, list] = {}
        self.logs: dict[str, str] = {}
        self.calls: list[tuple[str, str]] = []
        self.errors: dict[str, int] = {}  # "GET cronjobs" -> status

    def transport(self, method, path, headers, body, timeout):
        self.calls.append((method, path))
        parsed = urllib.parse.urlparse(path)
        for key, status in self.errors.items():
            verb, what = key.split()
            if method == verb and what in parsed.path:
                return status, b'{"message": "denied by test"}'
        if parsed.path.endswith("/cronjobs/renovate"):
            return (200, json.dumps(self.cron).encode()) if self.cron else (404, b'{"message": "not found"}')
        if parsed.path.endswith("/jobs") and method == "GET":
            return 200, json.dumps({"items": self.jobs}).encode()
        if parsed.path.endswith("/jobs") and method == "POST":
            created = json.loads(body)
            if any(j["metadata"]["name"] == created["metadata"]["name"] for j in self.jobs):
                return 409, b'{"message": "already exists"}'
            self.jobs.append(created)
            return 201, body
        if parsed.path.endswith("/pods"):
            selector = urllib.parse.parse_qs(parsed.query)["labelSelector"][0].split("=", 1)[1]
            return 200, json.dumps({"items": self.pods.get(selector, [])}).encode()
        if parsed.path.endswith("/log"):
            if headers.get("Accept") == "text/plain":  # what the real API does
                return 406, b'{"message": "none of the acceptable content types is supported"}'
            return 200, self.logs.get(parsed.path.split("/")[-2], "").encode()
        return 404, b"{}"


def runs_of(kube, **over):
    options = dict(namespace=NS, repositories=("demo",), dry_run=True, clock=lambda: NOW)
    options.update(over)
    return RenovateRuns(KubeClient(kube.transport), **options)


def failed_pod(kube):
    kube.pods["renovate-29002"] = [{
        "metadata": {"name": "renovate-29002-abc", "creationTimestamp": "2026-11-06T05:00:05Z"}, "spec": {"containers": [{"name": "renovate"}]},
        "status": {"containerStatuses": [{"state": {"terminated": {"exitCode": 137, "reason": "OOMKilled"}}}]},
    }]
    filler = [f"INFO step {i}" for i in range(40)]
    kube.logs["renovate-29002-abc"] = "\n".join(
        filler + [f"ERROR repository failed token=abcdef1234 for https://user:pw@dev.azure.com/org, Bearer eyJhbG.payload, pat {PAT}", "", "INFO done"]
    )


# ---------------------------------------------------------------- the schedule
@pytest.mark.parametrize(
    "expression,after,expected",
    [
        ("0 5 * * 1-5", datetime(2026, 11, 9, 4, 0, tzinfo=timezone.utc), "2026-11-09T05:00:00+00:00"),
        ("0 5 * * 1-5", datetime(2026, 11, 6, 6, 0, tzinfo=timezone.utc), "2026-11-09T05:00:00+00:00"),  # Friday after the run: next is Monday
        ("*/15 * * * *", datetime(2026, 11, 9, 4, 7, tzinfo=timezone.utc), "2026-11-09T04:15:00+00:00"),
        ("30 2 1 * *", datetime(2026, 11, 9, 4, 0, tzinfo=timezone.utc), "2026-12-01T02:30:00+00:00"),
        ("0 0 11 * 5", datetime(2026, 11, 9, 4, 0, tzinfo=timezone.utc), "2026-11-11T00:00:00+00:00"),  # the 11th (a Wednesday) or a Friday: either one is enough
        ("0 12 * * 7", datetime(2026, 11, 9, 4, 0, tzinfo=timezone.utc), "2026-11-15T12:00:00+00:00"),  # 7 is Sunday
    ],
)
def test_the_next_run_follows_the_cron_expression(expression, after, expected):
    assert next_run(expression, after).isoformat() == expected


@pytest.mark.parametrize("expression", ["@daily", "61 * * * *", "0 5 * *", "0 5 * * MON", "*/0 * * * *", ""])
def test_a_schedule_it_does_not_read_gives_no_next_run(expression):
    assert next_run(expression, NOW) is None


# ---------------------------------------------------------------- reading
def test_the_runs_show_schedule_next_run_and_the_result_of_each_owned_job():
    out = runs_of(FakeKube()).runs()
    assert out["status"] == "ok" and out["schedule"] == "0 5 * * 1-5" and out["next_run"] == "2026-11-09T05:00:00Z" and out["suspended"] is False
    assert out["last_scheduled"] == "2026-11-06T05:00:00Z" and out["last_successful"] == "2026-11-05T05:12:30Z" and out["dry_run"] is True
    assert [(r["job"], r["trigger"], r["state"]) for r in out["runs"]] == [
        ("renovate-29002", "scheduled", "failed"), ("renovate-manual-1", "manual", "succeeded"), ("renovate-29001", "scheduled", "succeeded"),
    ]  # the job another owner made is not Renovate's
    assert out["runs"][2]["duration_seconds"] == 750 and out["runs"][0]["reason"].startswith("BackoffLimitExceeded")
    assert out["running"] is False and out["flags"] == ["the last run (renovate-29002) failed: BackoffLimitExceeded Job has reached the specified backoff limit"]


def test_the_log_of_a_failed_last_run_comes_with_it_and_credentials_are_masked():
    kube = FakeKube()
    failed_pod(kube)
    out = runs_of(kube).runs()
    tail = out["log_tail"]
    assert len(tail) == 30 and tail[-1] == "INFO done" and all(len(line) <= 240 for line in tail)
    error = next(line for line in tail if line.startswith("ERROR"))
    assert PAT not in error and "abcdef1234" not in error and "user:pw" not in error and "eyJhbG" not in error and error.count("[redacted]") >= 3
    assert out["runs"][0]["exit_code"] == 137 and out["runs"][0]["termination_reason"] == "OOMKilled" and out["runs"][0]["pod"] == "renovate-29002-abc"


def test_a_good_last_run_shows_its_log_only_on_request():
    kube = FakeKube(jobs=HISTORY[1:])
    kube.pods["renovate-manual-1"] = [{"metadata": {"name": "renovate-manual-1-x", "creationTimestamp": "t"}, "spec": {"containers": [{"name": "renovate"}]}, "status": {}}]
    kube.logs["renovate-manual-1-x"] = "INFO DRY-RUN: Would commit files to branch renovate/aws-7.x"
    service = runs_of(kube)
    assert "log_tail" not in service.runs() and not any("/pods" in path for _, path in kube.calls)
    assert service.runs(with_log=True)["log_tail"] == ["INFO DRY-RUN: Would commit files to branch renovate/aws-7.x"]


def test_a_missing_cronjob_or_a_missing_permission_or_no_history_is_said_plainly():
    assert runs_of(FakeKube(cron=None)).runs()["status"] == "not_found"
    denied = FakeKube()
    denied.errors["GET cronjobs"] = 403
    out = runs_of(denied).runs()
    assert out["status"] == "unavailable" and "Role" in out["detail"]
    assert runs_of(FakeKube(jobs=[])).runs()["flags"] == ["no run is recorded: the job has not run yet, or its history was removed"]
    paused = {**CRON, "spec": {**CRON["spec"], "suspend": True}}
    out = runs_of(FakeKube(cron=paused, jobs=[])).runs()
    assert out["suspended"] is True and out["next_run"] == "" and "suspended" in out["flags"][0]

    def offline(*_):
        raise KubeError("the Kubernetes API is unreachable: URLError")

    assert RenovateRuns(KubeClient(offline), namespace=NS).runs()["status"] == "unavailable"


def test_a_running_job_is_reported_as_running():
    out = runs_of(FakeKube(jobs=[job("renovate-29003", "2026-11-09T03:55:00Z", state="running")])).runs()
    assert out["running"] is True and out["runs"][0]["state"] == "running" and out["flags"] == []


def test_credentials_in_a_log_line_are_masked():
    assert "Zm9vOmJhcg==" not in redact("Authorization: Basic Zm9vOmJhcg==")
    assert redact('{"token":"s3cr3t"}') == '{"token":"[redacted]"}'
    assert redact("clone https://x:y@dev.azure.com/o/p") == "clone https://[redacted]@dev.azure.com/o/p"
    assert redact("sha " + "0123456789abcdef0123456789abcdef01234567 and branch renovate/aws-7.x") == "sha 0123456789abcdef0123456789abcdef01234567 and branch renovate/aws-7.x"


# ---------------------------------------------------------------- starting a run (off by default)
def test_starting_a_run_is_switched_off_by_default_and_touches_nothing():
    kube = FakeKube()
    out = runs_of(kube).start("now please", "ra@example.com")
    assert out["status"] == "disabled" and "allow_trigger" in out["detail"] and "kubectl create job --from=cronjob/renovate" in out["detail"]
    assert kube.calls == []  # not even a read


def quiet_history():
    return [job("renovate-29001", "2026-11-05T05:00:00Z", finished="2026-11-05T05:12:30Z")]


def test_an_enabled_run_is_the_cronjobs_own_template_owned_by_it_and_marked_manual():
    kube = FakeKube(jobs=quiet_history())
    out = runs_of(kube, trigger_enabled=True).start("check the new aws provider\nnow", "code-analyser-agent (chat)")
    assert out["status"] == "started" and out["job"] == f"renovate-manual-{int(NOW.timestamp())}" and out["dry_run"] is True
    assert out["repositories"] == ["demo"] and "dry run" in out["detail"]
    created = kube.jobs[-1]
    assert created["metadata"]["annotations"][MANUAL] == "manual" and created["metadata"]["annotations"]["sre-agent/reason"] == "check the new aws provider now"
    assert created["metadata"]["ownerReferences"] == [{"apiVersion": "batch/v1", "kind": "CronJob", "name": "renovate", "uid": "cron-uid"}]
    assert created["metadata"]["labels"] == {"app": "renovate"} and created["spec"] == CRON["spec"]["jobTemplate"]["spec"]
    again = runs_of(kube, trigger_enabled=True, clock=lambda: NOW).start("", "x")  # the same second gives the same job name
    assert again["status"] == "rejected" and "already exists" in again["detail"]
    live = runs_of(kube, dry_run=False, trigger_enabled=True, clock=lambda: datetime(2026, 11, 9, 20, 0, tzinfo=timezone.utc))
    kube.jobs[-1]["status"] = {"startTime": "2026-11-09T04:00:00Z", "active": 1}
    assert "already active" in live.start("", "x")["detail"]


@pytest.mark.parametrize(
    "setup,fragment",
    [
        (lambda k: k.jobs.append(job("renovate-run", "2026-11-09T03:00:00Z", state="running")), "already active"),
        (lambda k: k.jobs.append(job("renovate-recent", "2026-11-09T03:50:00Z", finished="2026-11-09T03:55:00Z")), "minutes ago"),
        (lambda k: k.cron["spec"].update(suspend=True), "suspended"),
    ],
)
def test_a_run_is_refused_while_one_is_active_or_recent_or_the_job_is_suspended(setup, fragment):
    kube = FakeKube(cron={**CRON, "spec": dict(CRON["spec"])}, jobs=quiet_history())
    setup(kube)
    out = runs_of(kube, trigger_enabled=True).start("", "x")
    assert out["status"] == "rejected" and fragment in out["detail"] and not any(method == "POST" for method, _ in kube.calls)


def test_a_run_is_refused_when_the_scheduled_one_is_about_to_start():
    kube = FakeKube(jobs=quiet_history())
    soon = runs_of(kube, trigger_enabled=True, clock=lambda: datetime(2026, 11, 9, 4, 50, tzinfo=timezone.utc)).start("", "x")
    assert soon["status"] == "rejected" and "2026-11-09T05:00:00Z" in soon["detail"]
    late = runs_of(kube, trigger_enabled=True, clock=lambda: datetime(2026, 11, 9, 5, 30, tzinfo=timezone.utc)).start("", "x")
    assert late["status"] == "started"  # the job of 05:00 does not exist in this history, and the next one is tomorrow


def test_a_forbidden_or_duplicate_create_is_a_status_not_an_error():
    kube = FakeKube(jobs=quiet_history())
    kube.errors["POST jobs"] = 403
    out = runs_of(kube, trigger_enabled=True).start("", "x")
    assert out["status"] == "unavailable" and "Role" in out["detail"]
    kube.errors["POST jobs"] = 409
    assert runs_of(kube, trigger_enabled=True).start("", "x")["status"] == "rejected"


# ---------------------------------------------------------------- scan and targeted runs
def env_of(created):
    return {e["name"]: e["value"] for e in created["spec"]["template"]["spec"]["containers"][0].get("env", [])}


def test_a_scan_is_one_repository_in_forced_dry_run_with_a_debug_json_log_even_when_the_cronjob_is_live():
    kube = FakeKube(jobs=quiet_history())
    out = runs_of(kube, project="demo", dry_run=False, trigger_enabled=True).scan("demo", "what is new", "code-analyser-agent (chat)")
    assert out["status"] == "started" and out["mode"] == "scan" and out["dry_run"] is True and out["repositories"] == ["demo"]
    assert out["job"] == f"renovate-scan-{int(NOW.timestamp())}"
    created = kube.jobs[-1]
    assert env_of(created) == {"RENOVATE_REPOSITORIES": "demo/demo", "RENOVATE_DRY_RUN": "full", "LOG_LEVEL": "debug", "LOG_FORMAT": "json"}
    assert created["metadata"]["annotations"][MODE] == "scan" and created["metadata"]["annotations"][REPOSITORY] == "demo"
    assert CRON["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"][0].get("env") is None  # the template of the CronJob is not changed


def test_a_scan_replaces_the_variables_the_template_sets_and_does_not_wait_for_the_interval():
    cron = json.loads(json.dumps(CRON))
    cron["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"][0]["env"] = [{"name": "LOG_LEVEL", "value": "info"}, {"name": "HOME", "value": "/tmp"}]
    kube = FakeKube(cron=cron, jobs=[job("renovate-recent", "2026-11-09T03:50:00Z", finished="2026-11-09T03:55:00Z")])
    scan = runs_of(kube, project="p", trigger_enabled=True, clock=lambda: datetime(2026, 11, 9, 4, 50, tzinfo=timezone.utc))
    assert scan.scan("demo", "", "x")["status"] == "started"  # a run 55 minutes ago and one due in 10: fine for a dry run
    env = env_of(kube.jobs[-1])
    assert env["LOG_LEVEL"] == "debug" and env["HOME"] == "/tmp" and list(env).count("LOG_LEVEL") == 1
    assert runs_of(kube, project="p", trigger_enabled=True).trigger("demo", "", "x")["status"] == "rejected"  # a real run still waits


def test_a_targeted_run_names_one_repository_and_keeps_the_cronjobs_dry_run():
    kube = FakeKube(jobs=quiet_history())
    out = runs_of(kube, project="demo", repositories=("a", "b"), dry_run=False, trigger_enabled=True).trigger("b", "bump now", "x")
    assert out["status"] == "started" and out["mode"] == "targeted" and out["dry_run"] is False and out["repositories"] == ["b"] and "one pull request per update" in out["detail"]
    assert env_of(kube.jobs[-1]) == {"RENOVATE_REPOSITORIES": "demo/b"}  # dry run and log level stay the template's


@pytest.mark.parametrize("call", ["scan", "trigger"])
def test_scan_and_trigger_need_the_switch_a_covered_repository_a_project_and_no_active_run(call):
    kube = FakeKube(jobs=quiet_history())
    off = getattr(runs_of(kube, project="p"), call)("demo", "", "x")
    assert off["status"] == "disabled" and kube.calls == []
    on = runs_of(kube, project="p", trigger_enabled=True)
    assert getattr(on, call)("somewhere-else", "", "x")["status"] == "rejected" and getattr(on, call)("", "", "x")["status"] == "rejected"
    assert getattr(runs_of(kube, trigger_enabled=True), call)("demo", "", "x")["status"] == "unavailable"
    kube.jobs.append(job("renovate-run", "2026-11-09T03:00:00Z", state="running"))
    assert "already active" in getattr(on, call)("demo", "", "x")["detail"]
    assert not any(method == "POST" for method, _ in kube.calls)


def scan_job(name="renovate-scan-1", repository="demo", state="succeeded"):
    made = job(name, "2026-11-09T03:00:00Z", state=state, finished="2026-11-09T03:06:00Z")
    made["metadata"]["annotations"] |= {MODE: "scan", REPOSITORY: repository}
    return made


def scan_log(kube, name="renovate-scan-1"):
    kube.pods[name] = [{"metadata": {"name": f"{name}-x", "creationTimestamp": "2026-11-09T03:00:05Z"}, "spec": {"containers": [{"name": "renovate"}]}, "status": {}}]
    lookup = {"msg": "packageFiles with updates", "config": {
        "terraform": [{"packageFile": "eks/versions.tf", "deps": [
            {"depName": "hashicorp/aws", "currentValue": "6.1.0", "datasource": "terraform-provider", "updates": [{"newValue": "6.2.0", "updateType": "minor"}]},
            {"depName": "hashicorp/null", "currentValue": "3.2.0", "updates": []}]}],
        "helmv3": [{"packageFile": "chart/Chart.yaml", "deps": [{"depName": "debian", "currentValue": "bookworm-slim", "updates": [{"newValue": "bookworm-slim", "newDigest": "sha256:0123456789abcdef0123", "updateType": "digest"}]}]}],
        "dockerfile": [{"packageFile": "Dockerfile", "deps": [{"depName": "python", "currentValue": "3.12", "updates": [{"newValue": "3.13", "updateType": "minor"}, {"newValue": "4.0", "updateType": "major"}]}]}],
    }}
    kube.logs[f"{name}-x"] = "\n".join(
        ["plain text line", json.dumps({"msg": "noise"}), json.dumps(lookup), "{broken", json.dumps({"msg": "DRY-RUN: Would commit files to branch renovate/aws-6.x."})]
    )


def test_the_job_status_reads_one_named_run_including_a_scan():
    kube = FakeKube(jobs=[scan_job(), scan_job("renovate-scan-2", state="running")])
    ok = runs_of(kube).job_status("renovate-scan-2")
    assert ok["run"]["state"] == "running" and ok["run"]["mode"] == "scan" and ok["run"]["repository"] == "demo"
    assert runs_of(kube).job_status("nope")["status"] == "not_found"


def test_the_scan_log_is_read_for_the_newest_scan_of_the_repository_and_only_when_it_finished():
    kube = FakeKube(jobs=quiet_history() + [scan_job(), scan_job("renovate-scan-other", repository="elsewhere")])
    scan_log(kube)
    out = runs_of(kube).result_log("demo")
    assert out["status"] == "ok" and out["run"]["job"] == "renovate-scan-1" and "packageFiles with updates" in out["text"]
    assert runs_of(kube).result_log("never-scanned")["status"] == "not_found"
    kube.jobs.append(scan_job("renovate-scan-3", state="running"))
    kube.jobs[-1]["metadata"]["creationTimestamp"] = "2026-11-09T03:30:00Z"
    assert runs_of(kube).result_log("demo")["status"] == "running"
    assert runs_of(kube).result_log("demo", "renovate-scan-1")["status"] == "ok"
    failed = FakeKube(jobs=[scan_job(state="failed")])
    assert runs_of(failed).result_log("demo")["status"] == "failed"


def test_the_parser_lists_updates_and_branches_and_skips_what_is_not_json():
    kube = FakeKube(jobs=[scan_job()])
    scan_log(kube)
    parsed = renovate_results.parse(runs_of(kube).result_log("demo")["text"])
    assert [(u["manager"], u["package"], u["current"], u["new"], u["update_type"]) for u in parsed["updates"]] == [
        ("terraform", "hashicorp/aws", "6.1.0", "6.2.0", "minor"), ("helmv3", "debian", "bookworm-slim", "sha256:0123456789ab", "digest"),
        ("dockerfile", "python", "3.12", "3.13", "minor"), ("dockerfile", "python", "3.12", "4.0", "major"),
    ]
    assert parsed["update_count"] == 4 and parsed["branches"] == ["renovate/aws-6.x"] and "note" not in parsed
    empty = renovate_results.parse("INFO nothing structured here")
    assert empty["updates"] == [] and "renovate_scan" in empty["note"]


def test_updates_are_matched_to_the_pull_requests_that_carry_them():
    updates = [{"package": "hashicorp/aws"}, {"package": "python"}, {"package": "unmatched"}]
    prs = [
        {"id": 1, "title": "Update terraform aws to v6.2.0", "branch": "renovate/hashicorp-aws-6.x", "status": "active", "url": "u1"},
        {"id": 2, "title": "Update python docker tag", "branch": "renovate/python-3.x", "status": "active", "url": "u2"},
        {"id": 3, "title": "Update helm release", "branch": "renovate/helm", "status": "active", "url": "u3"},
    ]
    matched, rest = renovate_results.match_pull_requests(updates, prs)
    assert [m["pull_request"] and m["pull_request"]["id"] for m in matched] == [1, 2, None] and [pr["id"] for pr in rest] == [3]


# ---------------------------------------------------------------- the settings, the tools and the API
def test_the_trigger_is_off_unless_the_environment_turns_it_on(monkeypatch):
    for name in ("RENOVATE_TRIGGER_ENABLED", "RENOVATE_TRIGGER_MIN_INTERVAL_SECONDS", "RENOVATE_CRONJOB", "RENOVATE_NAMESPACE"):
        monkeypatch.delenv(name, raising=False)
    settings = Settings.from_env()
    assert settings.renovate_trigger_enabled is False and settings.renovate_trigger_min_interval == 900 and settings.renovate_cronjob == "renovate"
    monkeypatch.setenv("RENOVATE_TRIGGER_ENABLED", "true")
    monkeypatch.setenv("RENOVATE_NAMESPACE", "sre-agent")
    assert Settings.from_env().renovate_trigger_enabled is True and Settings.from_env().renovate_namespace == "sre-agent"


def test_the_tools_read_the_job_and_the_write_tool_says_disabled(build):
    service, _ = build(renovate_repositories=("repo",))
    kube = FakeKube()
    service.runs = runs_of(kube)
    mcp = build_mcp(lambda: service)
    tools = {t.name: t for t in asyncio.run(mcp.list_tools())}
    assert "WRITE." not in tools["renovate_runs"].description and "WRITE." in tools["request_renovate_run"].description
    out = call(mcp, "renovate_runs", {})
    assert out["status"] == "ok" and out["runs"][0]["job"] == "renovate-29002"
    assert call(mcp, "request_renovate_run", {"reason": "now"})["status"] == "disabled"
    assert call(mcp, "renovate_status", {})["enabled"] is True and not any(m == "POST" for m, _ in kube.calls)  # the static status never asks the cluster


def test_without_the_job_the_tools_say_so_and_the_static_status_stays_static(build):
    service, _ = build()
    mcp = build_mcp(lambda: service)
    assert call(mcp, "renovate_runs", {})["status"] == "unavailable" and call(mcp, "request_renovate_run", {})["status"] == "unavailable"


def test_the_http_api_serves_the_runs_and_leaves_the_engines_status_alone(build):
    from app import create_app

    service, _ = build(renovate_repositories=("repo",))
    kube = FakeKube()
    service.runs = runs_of(kube)
    client = TestClient(create_app(service.change, service))
    assert client.get("/v1/renovate/runs").json()["runs"][0]["job"] == "renovate-29002"
    before = len(kube.calls)
    assert client.get("/v1/renovate").json()["repositories"] == ["repo"] and len(kube.calls) == before  # the incident engine polls this one


def test_the_http_api_starts_a_run_and_says_why_it_cannot(build):
    from app import create_app

    service, _ = build(renovate_repositories=("repo",))
    client = TestClient(create_app(service.change, service))
    assert client.post("/v1/renovate/run", json={"requested_by": "anna@example.com"}).json()["status"] == "unavailable"  # no Renovate job in this release
