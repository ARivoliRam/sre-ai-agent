"""Request spans: nesting, detached roots, and MCP connection timing."""

from sre_agents import span


def by_name(exporter):
    return {finished.name: finished for finished in exporter.get_finished_spans()}


def test_span_nests_under_the_current_span_and_new_trace_detaches(recorded_spans):
    with span("outer", {"sre_agent.endpoint": "ask"}):
        with span("inner"):
            pass
        with span("detached", new_trace=True):
            pass
    spans = by_name(recorded_spans)
    assert spans["outer"].attributes["sre_agent.endpoint"] == "ask"
    assert spans["inner"].parent.span_id == spans["outer"].context.span_id
    assert spans["detached"].parent is None
    assert spans["detached"].context.trace_id != spans["outer"].context.trace_id


def test_span_records_the_exception_and_reraises(recorded_spans):
    try:
        with span("failing"):
            raise ValueError("boom")
    except ValueError:
        pass
    finished = by_name(recorded_spans)["failing"]
    assert finished.status.status_code.name == "ERROR"
    assert finished.events[0].name == "exception"


def test_spans_are_a_noop_without_a_tracer_provider():
    with span("untraced", {"a": 1}) as active:
        active.set_attribute("b", 2)


def test_connect_times_the_mcp_handshake_once_per_source(world, recorded_spans):
    scope = world.scope()
    scope.connect("kubernetes")
    scope.connect("kubernetes")
    connects = [finished for finished in recorded_spans.get_finished_spans() if finished.name == "sre_agent.mcp.connect"]
    assert len(connects) == 1
    assert connects[0].attributes["mcp.source"] == "kubernetes"
    assert connects[0].attributes["mcp.tool_count"] == len(world.servers["kubernetes"])
    scope.close()
