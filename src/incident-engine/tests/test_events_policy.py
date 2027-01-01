import pytest
from conftest import ROOT

from engine.events import Event, family_from_alertname, family_from_pod_state, workload_from_pod
from engine.policy import Policy
from engine.redact import normalize_template, redact


def test_template_normalization_removes_volatile_tokens():
    a = normalize_template("2026-10-21T09:00:01Z req 6f0b2c1e-1111-4222-8333-444455556666 failed after 1532 ms from 10.1.2.3:8080")
    b = normalize_template("2026-10-22T11:30:59Z req aaaaaaaa-1111-4222-8333-444455556666 failed after 7 ms from 10.9.9.9:443")
    assert a == b


def test_pod_suffix_is_normalized():
    assert normalize_template("pod payments-api-6d4f8b7c9d-abcde crashed") == normalize_template("pod payments-api-7c5b9d8f6-zyxwv crashed")


@pytest.mark.parametrize(
    "text",
    [
        "password=hunter2",
        "Authorization: Bearer abcdefghijklmnop",
        "key AKIAABCDEFGHIJKLMNOP",
        "postgres://admin:s3cret@db.internal/app",
        "contact someone@example.com",
    ],
)
def test_redaction_removes_secrets_and_pii(text):
    cleaned = redact(text)
    for leaked in ("hunter2", "abcdefghijklmnop", "AKIAABCDEFGHIJKLMNOP", "s3cret", "someone@example.com"):
        assert leaked not in cleaned


def test_fingerprint_ignores_pod_and_source_but_not_family():
    base = dict(source_id="1", cluster="c", environment="e", namespace="n", workload="w", failure_family="oom")
    a = Event(source="k8sengine", pod="w-1", **base)
    b = Event(source="alertmanager", pod="w-2", **{**base, "source_id": "2"})
    c = Event(source="k8sengine", **{**base, "source_id": "3", "failure_family": "crashloop"})
    assert a.fingerprint() == b.fingerprint() != c.fingerprint()


def test_oomkilled_wins_over_crashloopbackoff():
    assert family_from_pod_state("Running", ["CrashLoopBackOff", "OOMKilled"]) == "oom"
    assert family_from_pod_state("Running", ["CrashLoopBackOff"]) == "crashloop"
    assert family_from_pod_state("Pending", []) == "scheduling"
    assert family_from_pod_state("Running", [], restart_count=3) == "restarts"
    assert family_from_pod_state("Running", [], log_errors=True) == "log_error"


def test_alert_and_k8sengine_agree_on_the_family_for_the_same_problem():
    assert family_from_alertname("PodOOMKilled") == family_from_pod_state("Running", ["OOMKilled"])
    assert family_from_alertname("PodCrashLooping") == family_from_pod_state("Running", ["CrashLoopBackOff"])
    assert family_from_alertname("SomethingCustom") == "alert:somethingcustom"


def test_workload_from_pod_matches_k8sengine():
    assert workload_from_pod("payments-api-6d4f8b7c9d-abcde") == "payments-api"
    assert workload_from_pod("db-0") == "db"


def test_default_policy_loads_and_maps_severities():
    policy = Policy.load(str(ROOT / "policy" / "default.yaml"))
    resolved = policy.resolve("payments", "payments-api")
    assert resolved.for_severity("critical").name == "SEV2"
    assert resolved.for_severity("warning").ticket_after_seconds == 600
    assert resolved.stale_seconds("k8sengine") == 900
    assert resolved.stale_seconds("unknown-source") == 3600
    assert resolved.investigation.max_per_incident == 5 and resolved.investigation.reuse_findings_seconds == 21600


def test_trivy_scan_jobs_get_a_single_analysis_per_incident():
    policy = Policy.load(str(ROOT / "policy" / "default.yaml"))
    for workload in ("scan-vulnerabilityreport", "scan-configauditreport", "node-collector"):
        resolved = policy.resolve("trivy-system", workload)
        assert resolved.investigation.max_per_incident == 1
        assert resolved.for_severity("critical").name == "SEV4" and resolved.recurrence.reopen_window_seconds == 21600
    other = policy.resolve("trivy-system", "trivy-operator")
    assert other.investigation.max_per_incident == 5 and other.for_severity("critical").name == "SEV2"
    assert policy.resolve("payments", "scan-reports").investigation.max_per_incident == 5


def test_overrides_apply_by_glob_and_do_not_leak():
    raw = Policy.load(str(ROOT / "policy" / "default.yaml"))._raw
    raw["overrides"] = [{"match": {"namespace": "kube-*"}, "sev": {"SEV3": {"ticket_after_seconds": 1800}}}]
    policy = Policy(raw, "t")
    assert policy.resolve("kube-system", "x").for_severity("warning").ticket_after_seconds == 1800
    assert policy.resolve("payments", "x").for_severity("warning").ticket_after_seconds == 600


@pytest.mark.parametrize(
    "mutate",
    [
        lambda raw: raw["sev"]["SEV3"].pop("confirm_seconds"),
        lambda raw: raw["severity_map"].update(warning="SEV9"),
        lambda raw: raw["recurrence"].update(stability_seconds=-1),
        lambda raw: raw.update(evaluation_interval_seconds=0),
    ],
)
def test_invalid_policy_fails_at_startup(mutate):
    raw = Policy.load(str(ROOT / "policy" / "default.yaml"))._raw
    mutate(raw)
    with pytest.raises(ValueError):
        Policy(raw, "t")
