import threading
import time

import pytest

from sre_agents import isolation
from sre_agents.grants import GrantError, RemediationGrant
from sre_agents.registry import SUBAGENTS


class Event:
    def __init__(self, name, args):
        self.tool_use = {"name": name, "input": args}
        self.cancel_tool = False


class Named:
    def __init__(self, name):
        self.tool_name = name


def select(agent, mode, names, prometheus_configured=True):
    tools = [Named(name) for name in names]
    return isolation.select_tools(SUBAGENTS[agent], mode, tools, is_configured=lambda source: prometheus_configured)


def test_prometheus_binds_only_listed_read_tools():
    selection = select("prometheus", "read", ["query", "range_query", "list_alerts", "quit", "reload", "snapshot", "mystery"])
    assert selection.bound_names == ["list_alerts", "query", "range_query"]
    assert sorted(selection.denied) == ["quit", "reload", "snapshot"]
    assert selection.unlisted == ["mystery"]


def test_bound_tools_keep_a_stable_order_whatever_order_the_server_lists_them():
    forward = select("prometheus", "read", ["query", "list_alerts", "range_query"])
    backward = select("prometheus", "read", ["range_query", "list_alerts", "query"])
    expected = ["list_alerts", "query", "range_query"]
    assert [tool.tool_name for tool in forward.bound] == expected
    assert [tool.tool_name for tool in backward.bound] == expected


def test_grafana_drops_prometheus_proxy_tools_only_when_prometheus_agent_exists():
    names = ["search_dashboards", "get_dashboard_by_uid", "query_prometheus", "list_prometheus_label_names", "update_dashboard"]
    with_prom = select("grafana", "read", names, prometheus_configured=True)
    assert with_prom.bound_names == ["get_dashboard_by_uid", "search_dashboards"]
    assert sorted(with_prom.dropped) == ["list_prometheus_label_names", "query_prometheus"]
    assert with_prom.unlisted == ["update_dashboard"]

    without_prom = select("grafana", "read", names, prometheus_configured=False)
    assert "query_prometheus" in without_prom.bound_names
    assert without_prom.dropped == []


def test_azure_devops_write_tools_only_bound_in_write_mode():
    names = ["core_list_projects", "wit_work_item", "wit_work_item_write", "wit_work_item_comment_write", "wit_delete_work_item", "other"]
    read = select("azure_devops", "read", names)
    assert read.bound_names == ["core_list_projects", "wit_work_item"]
    assert sorted(read.withheld) == ["wit_delete_work_item", "wit_work_item_comment_write", "wit_work_item_write"]
    assert read.unlisted == ["other"]
    write = select("azure_devops", "write", names)
    assert "wit_work_item_write" in write.bound_names and "wit_work_item_comment_write" in write.bound_names


def test_grafana_mcp_2_renames_the_alerting_rules_tool_and_the_agent_binds_either_name():
    names = ["alerting_manage_rules", "alerting_rules_read", "alerting_manage_silences", "alerting_silences_read", "list_dashboard_versions", "search_dashboards"]
    read = select("grafana", "read", names)
    assert sorted(read.bound_names) == ["alerting_manage_rules", "alerting_rules_read", "search_dashboards"]
    assert sorted(read.unlisted) == ["alerting_manage_silences", "alerting_silences_read", "list_dashboard_versions"]


def test_azure_devops_attachment_upload_and_link_are_write_tools():
    names = ["wit_work_item_attachment", "wit_work_item_attachment_upload", "wit_work_item_attachment_link"]
    read = select("azure_devops", "read", names)
    assert read.bound_names == ["wit_work_item_attachment"]
    assert sorted(read.withheld) == ["wit_work_item_attachment_link", "wit_work_item_attachment_upload"]
    assert sorted(select("azure_devops", "write", names).bound_names) == sorted(names)


def test_kubernetes_investigate_is_read_only_and_never_binds_exec_or_config():
    names = [
        "pods_list", "pods_get", "resources_get", "resources_create_or_update", "resources_scale", "pods_delete",
        "pods_exec", "pods_run", "resources_delete", "configuration_view", "brand_new_tool",
    ]
    investigate = select("kubernetes", "investigate", names)
    assert investigate.bound_names == ["pods_get", "pods_list", "resources_get"]
    assert sorted(investigate.withheld) == ["pods_delete", "resources_create_or_update", "resources_scale"]
    assert sorted(investigate.denied) == ["configuration_view", "pods_exec", "pods_run", "resources_delete"]
    assert investigate.unlisted == ["brand_new_tool"]

    remediate = select("kubernetes", "remediate", names)
    assert {"resources_create_or_update", "resources_scale", "pods_delete"} <= set(remediate.bound_names)
    assert "pods_exec" not in remediate.bound_names and "resources_delete" not in remediate.bound_names


def test_allowlisted_tools_missing_on_the_server_are_reported():
    selection = select("kubernetes", "investigate", ["pods_list"])
    assert "pods_get" in selection.missing and "pods_list" not in selection.missing


def test_arg_guard_limits_multiplexed_tools_to_read_operations():
    guard = isolation.make_arg_guard(SUBAGENTS["grafana"].policy)
    blocked = Event("alerting_manage_rules", {"operation": "delete"})
    guard(blocked)
    assert blocked.cancel_tool
    missing = Event("alerting_manage_rules", {})
    guard(missing)
    assert missing.cancel_tool
    allowed = Event("alerting_manage_rules", {"operation": "list"})
    guard(allowed)
    assert not allowed.cancel_tool
    other = Event("search_dashboards", {"query": "x"})
    guard(other)
    assert not other.cancel_tool
    assert isolation.make_arg_guard(SUBAGENTS["prometheus"].policy) is None


@pytest.mark.parametrize(
    "args,blocked",
    [
        ({}, True),
        ({"namespace": "  "}, True),
        ({"fieldSelector": "type=Warning"}, True),
        ({"namespace": "demo-importer"}, False),
        ({"fieldSelector": "type=Warning,involvedObject.kind=Pod"}, False),
        ({"fieldSelector": "involvedObject.name=api-1"}, False),
    ],
)
def test_kubernetes_events_list_must_be_scoped(args, blocked):
    guard = isolation.make_scope_guard(SUBAGENTS["kubernetes"].policy)
    event = Event("events_list", args)
    guard(event)
    assert bool(event.cancel_tool) is blocked
    if blocked:
        assert "involvedObject.kind=Pod" in event.cancel_tool


def test_scope_guard_ignores_other_tools_and_agents_without_scope_rules():
    guard = isolation.make_scope_guard(SUBAGENTS["kubernetes"].policy)
    other = Event("pods_list", {})
    guard(other)
    assert not other.cancel_tool
    assert isolation.make_scope_guard(SUBAGENTS["prometheus"].policy) is None


@pytest.mark.parametrize(
    "args,blocked",
    [
        ({"kind": "Secret", "name": "db"}, True),
        ({"kind": " secrets "}, True),
        ({"kind": "Pod", "name": "api"}, False),
        ({"resource": "apiVersion: v1\nkind: Secret\nmetadata:\n  name: x"}, True),
        ({"resource": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: x"}, False),
    ],
)
def test_secret_guard(args, blocked):
    event = Event("resources_get", args)
    isolation.secret_kind_guard(event)
    assert bool(event.cancel_tool) is blocked


def test_namespace_guard_pins_writes_to_the_approved_namespace():
    guard = isolation.make_namespace_guard("oom-test", SUBAGENTS["kubernetes"].policy.write)
    ok = Event("resources_scale", {"namespace": "oom-test", "name": "api"})
    guard(ok)
    assert not ok.cancel_tool
    wrong = Event("resources_scale", {"namespace": "prod", "name": "api"})
    guard(wrong)
    assert wrong.cancel_tool
    implicit = Event("resources_scale", {"name": "api"})
    guard(implicit)
    assert implicit.cancel_tool
    manifest_mismatch = Event(
        "resources_create_or_update",
        {"namespace": "oom-test", "resource": "kind: Deployment\nmetadata:\n  name: api\n  namespace: prod\n"},
    )
    guard(manifest_mismatch)
    assert manifest_mismatch.cancel_tool
    read = Event("resources_get", {"namespace": "prod", "name": "api"})
    guard(read)
    assert not read.cancel_tool


def test_remediation_grant_is_single_use_and_expires():
    grant = RemediationGrant.issue(incident_key="k", namespace="oom-test")
    grant.ensure_valid()
    grant.consume()
    with pytest.raises(GrantError):
        grant.consume()
    expired = RemediationGrant.issue(incident_key="k", namespace="oom-test", ttl_seconds=0.01)
    time.sleep(0.05)
    with pytest.raises(GrantError):
        expired.ensure_valid()
    with pytest.raises(GrantError):
        RemediationGrant.issue(incident_key="", namespace="oom-test")


def test_grant_consumption_is_race_free():
    grant = RemediationGrant.issue(incident_key="k", namespace="ns")
    wins = []

    def attempt():
        try:
            grant.consume()
            wins.append(1)
        except GrantError:
            pass

    threads = [threading.Thread(target=attempt) for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(wins) == 1
