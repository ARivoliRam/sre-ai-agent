import json
from types import SimpleNamespace

import pytest

from sre_agents.compaction import cap_text, compact_text, shrink_events, shrink_pod_table, shrink_prometheus_result
from sre_agents.hooks import make_result_compactor

POD_HEADER = ["NAMESPACE", "APIVERSION", "KIND", "NAME", "READY", "STATUS", "RESTARTS", "AGE", "IP", "NODE",
              "NOMINATED NODE", "READINESS GATES", "LABELS"]
POD_ROWS = [
    ["monitoring", "v1", "Pod", "agent-pernode-elastic-agent-2m5db", "1/1", "Running", "0", "25h", "10.45.212.22",
     "ip-10-45-212-22.ec2.internal", "<none>", "<none>",
     "controller-revision-hash=979cfbbf6,name=agent-pernode-elastic-agent,topology.kubernetes.io/zone=us-east-1c"],
    ["monitoring", "v1", "Pod", "grafana-0", "3/3", "Running", "2 (1h ago)", "3d", "10.45.212.9",
     "ip-10-45-212-22.ec2.internal", "<none>", "<none>", "app.kubernetes.io/name=grafana"],
]


def pod_table(rows=POD_ROWS):
    table = [POD_HEADER, *rows]
    widths = [max(len(row[index]) for row in table) + 3 for index in range(len(POD_HEADER))]
    return "\n".join("".join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip() for row in table)


def test_pod_table_drops_label_ip_and_gate_columns_but_keeps_restarts_and_status():
    text = pod_table()
    shrunk = shrink_pod_table(text)
    assert shrunk.splitlines()[0] == "NAMESPACE | NAME | READY | STATUS | RESTARTS | AGE | NODE"
    assert "monitoring | grafana-0 | 3/3 | Running | 2 (1h ago) | 3d | ip-10-45-212-22.ec2.internal" in shrunk
    assert "controller-revision-hash" not in shrunk and "10.45.212.22" not in shrunk and "<none>" not in shrunk
    assert len(shrunk) < len(text) / 2


@pytest.mark.parametrize("text", [
    "",
    "NAMESPACE   NAME\nmonitoring   a",
    "pods_list:error",
    "NAMESPACE   NAME   STATUS   RESTARTS\n",
])
def test_pod_table_returns_none_for_other_text(text):
    assert shrink_pod_table(text) is None


def test_pod_table_keeps_the_original_when_a_row_is_misaligned():
    text = pod_table()
    broken = text.replace("grafana-0", "grafana 0")
    assert shrink_pod_table(broken) is None


EVENTS = """# The following events (YAML format) were found:
- InvolvedObject:
    Kind: SecretStore
    Name: aws
    apiVersion: external-secrets.io/v1
  Message: store validated
  Namespace: kube-system
  Reason: Valid
  Timestamp: 2026-10-15 10:00:00 +0000 UTC
  Type: Normal
- InvolvedObject:
    Kind: Pod
    Name: api-1
    apiVersion: v1
  Message: 'policy require-labels fail: validation error:
    label ''team'' is required. rule check failed'
  Namespace: kube-system
  Reason: PolicyViolation
  Timestamp: 2026-10-15 10:05:00 +0000 UTC
  Type: Warning
- InvolvedObject:
    Kind: SecretStore
    Name: aws
    apiVersion: external-secrets.io/v1
  Message: store validated
  Namespace: kube-system
  Reason: Valid
  Timestamp: 2026-10-15 10:00:00 +0000 UTC
  Type: Normal
"""


def test_events_become_one_line_each_with_duplicates_merged():
    shrunk = shrink_events(EVENTS)
    lines = shrunk.splitlines()
    assert lines[0] == "events (3; time type reason object: message):"
    assert lines[1] == "2026-10-15 10:00:00Z Normal Valid SecretStore/aws: store validated (x2)"
    assert lines[2] == (
        "2026-10-15 10:05:00Z Warning PolicyViolation Pod/api-1: policy require-labels fail: validation error: "
        "label 'team' is required. rule check failed"
    )
    assert len(lines) == 3


def test_events_name_the_namespace_only_when_there_are_several():
    other = EVENTS.replace("Name: api-1\n    apiVersion: v1\n  Message: 'policy require-labels fail: validation error:\n"
                           "    label ''team'' is required. rule check failed'\n  Namespace: kube-system",
                           "Name: api-1\n    apiVersion: v1\n  Message: boom\n  Namespace: prod")
    assert "prod/Pod/api-1" in shrink_events(other)
    assert "kube-system/SecretStore/aws" in shrink_events(other)


@pytest.mark.parametrize("text", ["", "events: none", "# The following events (YAML format) were found:\n", "# The following events\nnot yaml"])
def test_events_return_none_for_other_text(text):
    assert shrink_events(text) is None


def prometheus(lines, warnings=None):
    return json.dumps({"result": "\n".join(lines), "warnings": warnings})


def test_prometheus_series_share_labels_in_one_header():
    text = prometheus([
        '{container="api", namespace="monitoring", pod="api-1"} => 3 @[1760000000]',
        '{container="api", namespace="monitoring", pod="api-2"} => 1.5 @[1760000000]',
        '{container="side", namespace="monitoring", pod="api-2"} => 1 @[1760000000]',
    ])
    shrunk = shrink_prometheus_result(text)
    assert shrunk.splitlines() == [
        '3 series | common labels: namespace="monitoring" | evaluated at @[1760000000]',
        '{container="api", pod="api-1"} => 3',
        '{container="api", pod="api-2"} => 1.5',
        '{container="side", pod="api-2"} => 1',
    ]
    assert len(shrunk) < len(text)


def test_prometheus_keeps_distinct_timestamps_and_warnings():
    text = prometheus([
        '{pod="a"} => 1 @[1760000000]', '{pod="b"} => 2 @[1760000060]', '{pod="c"} => 3 @[1760000120]',
    ], warnings=["partial response"])
    shrunk = shrink_prometheus_result(text)
    assert "evaluated at" not in shrunk
    assert '{pod="b"} => 2 @[1760000060]' in shrunk
    assert shrunk.endswith("warnings: ['partial response']")


@pytest.mark.parametrize("text", [
    "not json",
    json.dumps({"result": "", "warnings": None}),
    prometheus(['{pod="a"} => 1 @[1]', '{pod="b"} => 2 @[1]']),  # too short to be worth it
    prometheus(['{pod="a"} => 1 @[1]', 'garbage line', '{pod="c"} => 3 @[1]']),
    prometheus(['{pod="a",x="1"} => 1 @[1]', '{pod="b"} => 2 @[1]', '{pod="c"} => 3 @[1]']),  # labels do not round-trip
    json.dumps([1, 2, 3]),
])
def test_prometheus_returns_none_for_other_text(text):
    assert shrink_prometheus_result(text) is None


def test_cap_text_truncates_at_a_line_boundary_with_a_notice():
    text = "\n".join(f"line {index:03d}" for index in range(100))
    capped = cap_text(text, 200)
    assert capped.startswith("line 000")
    assert "[truncated: showed" in capped and f"of {len(text)} characters" in capped
    assert capped.split("\n[truncated")[0].splitlines()[-1].startswith("line ")
    assert cap_text(text, len(text)) == text
    assert cap_text(text, 0) == text


def test_compact_text_dispatches_by_tool_and_always_caps():
    assert compact_text("pods_list", pod_table(), 100000).startswith("NAMESPACE | NAME")
    assert compact_text("pods_list_in_namespace", pod_table(), 100000).startswith("NAMESPACE | NAME")
    assert compact_text("events_list", EVENTS, 100000).startswith("events (3;")
    assert compact_text("resources_list", pod_table(), 100000) == pod_table()
    assert "[truncated" in compact_text("resources_list", "x" * 500, 100)


def hook_event(name, blocks, status="success"):
    return SimpleNamespace(tool_use={"name": name}, result={"status": status, "content": blocks})


def test_result_compactor_shrinks_successful_results_in_place():
    hook = make_result_compactor(100000, agent="kubernetes")
    event = hook_event("pods_list", [{"text": pod_table()}])
    hook(event)
    assert event.result["content"][0]["text"].startswith("NAMESPACE | NAME")


def test_result_compactor_leaves_errors_and_non_text_blocks_alone():
    hook = make_result_compactor(10, agent="kubernetes")
    failed = hook_event("pods_list", [{"text": "x" * 50}], status="error")
    hook(failed)
    assert failed.result["content"][0]["text"] == "x" * 50
    structured = hook_event("query", [{"json": {"a": 1}}, {"text": "y" * 50}])
    hook(structured)
    assert structured.result["content"][0] == {"json": {"a": 1}}
    assert "[truncated" in structured.result["content"][1]["text"]
