import json
import math
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from sre_agents import charts, prime_chat
from sre_agents.charts import (
    CATEGORY_TOOL_NAME,
    TOOL_NAME,
    ChartError,
    charts_available,
    charts_status,
    make_category_chart_tool,
    make_chart_tool,
    resolve_chart_markers,
    strip_chart_markers,
)
from sre_agents.scope import RequestScope

NOW_ISH = 1_760_000_000.0


@pytest.fixture
def chart_env(monkeypatch):
    monkeypatch.setenv("CHARTS_ENABLED", "true")
    monkeypatch.setenv("PROMETHEUS_URL", "http://prom.test:9090/")
    for name in ("CHART_MAX_SERIES", "CHART_MAX_POINTS", "CHART_MAX_PER_REQUEST"):
        monkeypatch.delenv(name, raising=False)


def scope_for_tests() -> RequestScope:
    return RequestScope(endpoint="test", profile="chat", deadline_seconds=30.0)


def series(labels, values, start=NOW_ISH):
    return {"metric": labels, "values": [[start + 60 * index, str(value)] for index, value in enumerate(values)]}


@pytest.fixture
def prometheus(monkeypatch, chart_env):
    calls = []
    answers = {}

    def fake(base_url, query, start, end, step):
        calls.append({"base_url": base_url, "query": query, "start": start, "end": end, "step": step})
        result = answers.get(query, [])
        if isinstance(result, Exception):
            raise result
        return result

    monkeypatch.setattr(charts, "_query_range", fake)
    fake.calls = calls
    fake.answers = answers
    return fake


def run(scope, **arguments):
    return make_chart_tool(scope)(**arguments)


def test_one_series_is_scaled_to_a_binary_unit_and_stored_for_the_response(prometheus):
    mib = 1024 * 1024
    prometheus.answers["mem"] = [series({"pod": "api-0", "namespace": "n"}, [100 * mib, 150 * mib, 330 * mib])]
    scope = scope_for_tests()
    text = run(scope, queries=["mem"], title="api memory", unit="bytes", range_minutes=120)
    assert text.startswith("CHART_READY id=c1 ")
    assert "unit MiB" in text and "<<<CHART:c1>>>" in text
    assert "min 100 | avg 193.3 | max 330 | last 330" in text
    [chart] = scope.charts
    assert chart["id"] == "c1" and chart["type"] == "timeseries_chart" and chart["unit"] == "MiB"
    [trace] = chart["figure"]["data"]
    assert trace["y"] == [100.0, 150.0, 330.0]
    assert trace["x"] == [int((NOW_ISH + 60 * index) * 1000) for index in range(3)]
    assert chart["figure"]["layout"]["title"]["text"] == "api memory"
    assert chart["figure"]["layout"]["yaxis"]["title"]["text"] == "MiB"
    assert prometheus.calls[0]["base_url"] == "http://prom.test:9090"
    assert chart["queries"] == ["mem"]


def test_bar_chart_uses_whole_buckets_on_round_boundaries_and_period_aligned_bars(prometheus):
    prometheus.answers["avg"] = [series({}, [10, 20, 30])]
    scope = scope_for_tests()
    text = run(scope, queries=["avg"], chart_type="bar", step_seconds=1800, range_minutes=300, unit="percent", title="cpu")
    call = prometheus.calls[0]
    assert call["step"] == 1800 and call["start"] % 1800 == 0 and call["end"] % 1800 == 0
    assert call["end"] - call["start"] == 300 * 60 - 1800  # ten timestamps = ten buckets, none before the window
    [chart] = scope.charts
    assert chart["chart_type"] == "bar" and chart["window"]["step_seconds"] == 1800
    assert chart["window"]["start"] < chart["window"]["end"]
    [trace] = chart["figure"]["data"]
    assert trace["type"] == "bar" and trace["xperiod"] == 1_800_000 and trace["xperiodalignment"] == "middle"
    assert trace["x"] == [int((NOW_ISH + 60 * index - 1800) * 1000) for index in range(3)]
    layout = chart["figure"]["layout"]
    assert layout["barmode"] == "group" and layout["yaxis"]["rangemode"] == "tozero"
    assert "bars: one per 1800s interval, labelled by interval start" in text and "step changed" not in text


@pytest.mark.parametrize("minutes, requested, expected", [
    (300, 0, 600),
    (10_080, 0, 14_400),
    (360, 15, 300),
    (300, 1500, 1800),
    (180, 10_800, 10_800),
    (720, 28_800, 28_800),
    (120, 1200, 1200),
])
def test_bar_step_is_chosen_rounded_and_capped_at_a_hundred_bars(prometheus, minutes, requested, expected):
    prometheus.answers["q"] = [series({}, [1, 2])]
    text = run(scope_for_tests(), queries=["q"], chart_type="bar", range_minutes=minutes, step_seconds=requested)
    call = prometheus.calls[0]
    assert call["step"] == expected
    assert (call["end"] - call["start"]) / call["step"] <= 100
    assert ("step changed" in text) == (requested not in (0, expected))


def test_line_charts_stay_lines_and_chart_type_is_validated(prometheus):
    prometheus.answers["q"] = [series({}, [1, 2])]
    scope = scope_for_tests()
    run(scope, queries=["q"])
    assert scope.charts[0]["chart_type"] == "line" and scope.charts[0]["figure"]["data"][0]["type"] == "scatter"
    text = run(scope, queries=["q"], chart_type="furnace")
    assert text.startswith("ERROR:") and "chart_type must be one of" in text and CATEGORY_TOOL_NAME in text and len(scope.charts) == 1


def test_common_labels_are_left_out_of_series_names_and_queries_are_prefixed(prometheus):
    prometheus.answers["a"] = [
        series({"namespace": "n", "pod": "p1"}, [1, 2]),
        series({"namespace": "n", "pod": "p2"}, [3, 4]),
    ]
    prometheus.answers["b"] = [series({}, [5, 6])]
    scope = scope_for_tests()
    run(scope, queries=["a", "b"], labels=["usage", "limit"], unit="cores")
    names = [trace["name"] for trace in scope.charts[0]["figure"]["data"]]
    assert names == ["usage \u00b7 p1", "usage \u00b7 p2", "limit"]
    assert scope.charts[0]["figure"]["layout"]["showlegend"] is True


def test_a_single_labelled_series_is_named_by_its_label(prometheus):
    prometheus.answers["a"] = [series({"pod": "p1", "namespace": "n"}, [1, 2])]
    scope = scope_for_tests()
    run(scope, queries=["a"], labels=["usage"])
    run(scope, queries=["a"])
    assert [chart["figure"]["data"][0]["name"] for chart in scope.charts] == ["usage", "pod=p1, namespace=n"]


def test_summary_shows_series_labels_and_queries_without_samples(prometheus):
    prometheus.answers["usage"] = [series({"pod": "api-0", "namespace": "n"}, [1, 2])]
    text = run(scope_for_tests(), queries=["usage", "limit"], labels=["usage", "limit"])
    assert "- usage [pod=api-0, namespace=n]: min 1 | avg 1.5 | max 2 | last 2" in text
    assert "No samples for query 2." in text and "at most 3 sentences" in text and "No table" in text


def test_non_finite_samples_become_gaps(prometheus):
    prometheus.answers["q"] = [series({}, ["1", "NaN", "+Inf", "4"])]
    scope = scope_for_tests()
    run(scope, queries=["q"])
    assert scope.charts[0]["figure"]["data"][0]["y"] == [1.0, None, None, 4.0]


def test_empty_result_is_reported_as_no_data_and_stores_nothing(prometheus):
    scope = scope_for_tests()
    text = run(scope, queries=["missing"])
    assert text.startswith("NO_DATA") and scope.charts == []
    prometheus.answers["all_nan"] = [series({}, ["NaN", "NaN"])]
    assert run(scope, queries=["all_nan"]).startswith("NO_DATA")


def test_too_many_series_asks_the_model_to_aggregate(prometheus):
    prometheus.answers["wide"] = [series({"pod": f"p{index}"}, [1, 2]) for index in range(9)]
    scope = scope_for_tests()
    text = run(scope, queries=["wide"])
    assert text.startswith("ERROR:") and "sum by" in text and "topk" in text
    assert scope.charts == []


@pytest.mark.parametrize("arguments, expected", [
    ({"queries": []}, "between 1 and 4"),
    ({"queries": ["a"] * 5}, "between 1 and 4"),
    ({"queries": ["x" * 2001]}, "at most 2000"),
    ({"queries": ["a"], "unit": "furlongs"}, "unit must be one of"),
    ({"queries": ["a"], "range_minutes": "soon"}, "range_minutes must be a number"),
])
def test_invalid_arguments_return_an_error_the_model_can_fix(prometheus, arguments, expected):
    text = run(scope_for_tests(), **arguments)
    assert text.startswith("ERROR:") and expected in text
    assert prometheus.calls == []


def test_prometheus_failures_are_returned_not_raised(prometheus):
    prometheus.answers["bad"] = ChartError("Prometheus rejected the query (HTTP 400): parse error")
    scope = scope_for_tests()
    assert run(scope, queries=["bad"]) == "ERROR: Prometheus rejected the query (HTTP 400): parse error"
    assert scope.charts == []


def test_window_is_clamped_and_the_step_keeps_points_under_the_limit(prometheus):
    prometheus.answers["q"] = [series({}, [1, 2])]
    scope = scope_for_tests()
    text = run(scope, queries=["q"], range_minutes=100_000)
    assert "window limited to 7 days" in text
    call = prometheus.calls[0]
    assert math.isclose(call["end"] - call["start"], 7 * 24 * 3600, abs_tol=2)
    assert call["step"] == 1800 and (7 * 24 * 3600) / call["step"] <= 500
    run(scope, queries=["q"], range_minutes=1, step_seconds=0)
    assert prometheus.calls[1]["step"] == 15 and math.isclose(prometheus.calls[1]["end"] - prometheus.calls[1]["start"], 300, abs_tol=2)
    run(scope, queries=["q"], range_minutes=60, step_seconds=100)
    assert prometheus.calls[2]["step"] == 120


def test_only_a_few_charts_per_request(prometheus):
    prometheus.answers["q"] = [series({}, [1, 2])]
    scope = scope_for_tests()
    for _ in range(3):
        assert run(scope, queries=["q"]).startswith("CHART_READY")
    assert run(scope, queries=["q"]).startswith("ERROR: at most 3 charts")
    assert [chart["id"] for chart in scope.charts] == ["c1", "c2", "c3"]


def test_markup_in_labels_and_titles_is_removed(prometheus):
    prometheus.answers["q"] = [series({"pod": "<img src=x onerror=alert(1)>"}, [1, 2]), series({"pod": "ok"}, [1, 2])]
    scope = scope_for_tests()
    run(scope, queries=["q"], title="<b>cpu</b> & more")
    chart = scope.charts[0]
    assert "<" not in chart["title"] and ">" not in chart["title"] and "&" not in chart["title"]
    assert all("<" not in trace["name"] and ">" not in trace["name"] for trace in chart["figure"]["data"])


def test_an_exhausted_deadline_is_an_error(prometheus):
    scope = RequestScope(endpoint="test", profile="chat", deadline_seconds=0.0)
    assert run(scope, queries=["q"]).startswith("ERROR: the request time budget")


def test_availability_follows_the_flag_the_url_and_the_plotly_import(monkeypatch):
    for name in ("CHARTS_ENABLED", "PROMETHEUS_URL"):
        monkeypatch.delenv(name, raising=False)
    assert not charts_available() and charts_status()["enabled"] is False
    monkeypatch.setenv("CHARTS_ENABLED", "true")
    assert not charts_available() and "PROMETHEUS_URL" in charts_status()["reason"]
    monkeypatch.setenv("PROMETHEUS_URL", "ftp://prom")
    assert not charts_available()
    monkeypatch.setenv("PROMETHEUS_URL", "http://prom:9090")
    assert charts_available() and charts_status()["enabled"] is True
    monkeypatch.setattr(charts, "go", None)
    assert not charts_available() and "plotly" in charts_status()["reason"]


# ---- more kinds of time series chart -------------------------------------------------------------------------------------


def test_area_and_stacked_area_fill_and_stack_the_series(prometheus):
    prometheus.answers["q"] = [series({"ns": "a"}, [1, 2]), series({"ns": "b"}, [3, 4])]
    scope = scope_for_tests()
    run(scope, queries=["q"], chart_type="area", unit="count")
    run(scope, queries=["q"], chart_type="stacked_area", unit="count")
    area, stacked = (chart["figure"]["data"] for chart in scope.charts)
    assert [trace["fill"] for trace in area] == ["tozeroy", "tozeroy"] and not any(trace.get("stackgroup") for trace in area)
    assert [trace["stackgroup"] for trace in stacked] == ["one", "one"] and all(trace["type"] == "scatter" for trace in stacked)
    assert scope.charts[0]["chart_type"] == "area" and scope.charts[0]["figure"]["layout"]["yaxis"]["rangemode"] == "tozero"


def test_stacked_bars_stack_and_a_three_hour_bucket_is_one_bar_per_three_hours(prometheus):
    prometheus.answers["q"] = [series({"caller": "prime"}, [1, 2]), series({"caller": "manager"}, [3, 4])]
    scope = scope_for_tests()
    text = run(scope, queries=["q"], chart_type="stacked_bar", range_minutes=720, step_seconds=10_800)
    [chart] = scope.charts
    assert chart["figure"]["layout"]["barmode"] == "stack" and chart["window"]["step_seconds"] == 10_800
    assert chart["figure"]["layout"]["xaxis"]["dtick"] == 10_800_000  # a tick at each bucket boundary, so a bar's hours are readable
    assert "bars: one per 10800s interval" in text and "step changed" not in text
    call = prometheus.calls[0]
    assert call["start"] % 10_800 == 0 and call["end"] % 10_800 == 0


def test_histogram_buckets_become_a_latency_heatmap_of_per_bucket_counts(prometheus):
    prometheus.answers["h"] = [
        series({"le": "+Inf"}, [5, 9]),
        series({"le": "0.1"}, [1, 2]),
        series({"le": "0.5"}, [4, 6]),
    ]
    scope = scope_for_tests()
    text = run(scope, queries=["h"], chart_type="heatmap", unit="seconds", title="request latency")
    [chart] = scope.charts
    [trace] = chart["figure"]["data"]
    assert trace["type"] == "heatmap"
    assert trace["y"] == ["\u22640.1 s", "\u22640.5 s", ">0.5 s"]
    assert trace["z"] == [[1.0, 2.0], [3.0, 4.0], [1.0, 3.0]]
    assert trace["x"] == [int((NOW_ISH + 60 * index) * 1000) for index in range(2)]
    assert chart["type"] == "timeseries_chart" and chart["chart_type"] == "heatmap" and chart["unit"] == "s"
    assert "heatmap: one row per histogram bucket" in text and "\u22640.5 s: 7 samples (50%)" in text


def test_heatmap_without_buckets_has_one_row_per_series_and_gaps_stay_gaps(prometheus):
    prometheus.answers["q"] = [series({"pod": "a"}, [1, 2]), series({"pod": "b"}, [3, "NaN"])]
    scope = scope_for_tests()
    text = run(scope, queries=["q"], chart_type="heatmap", unit="percent")
    [trace] = scope.charts[0]["figure"]["data"]
    assert trace["y"] == ["a", "b"] and trace["z"] == [[1.0, 2.0], [3.0, None]]
    assert "heatmap: one row per series" in text


def test_a_heatmap_with_a_bad_le_label_or_too_many_buckets_is_an_error(prometheus):
    prometheus.answers["bad"] = [series({"le": "soon"}, [1, 2])]
    assert "not a number" in run(scope_for_tests(), queries=["bad"], chart_type="heatmap")
    prometheus.answers["wide"] = [series({"le": str(index)}, [index, index]) for index in range(41)]
    text = run(scope_for_tests(), queries=["wide"], chart_type="heatmap")
    assert text.startswith("ERROR:") and "limit 40" in text and "sum by (le)" in text


def test_histogram_shows_the_spread_of_the_sampled_values(prometheus):
    prometheus.answers["q"] = [series({}, [10, 20, 20, 30, "NaN"])]
    scope = scope_for_tests()
    text = run(scope, queries=["q"], chart_type="histogram", unit="percent", title="cpu")
    [trace] = scope.charts[0]["figure"]["data"]
    layout = scope.charts[0]["figure"]["layout"]
    assert trace["type"] == "histogram" and trace["x"] == [10.0, 20.0, 20.0, 30.0]
    assert layout["yaxis"]["title"]["text"] == "samples" and layout["xaxis"]["title"]["text"] == "%"
    assert "histogram of the sampled values" in text


# ---- charts of values at one moment ----------------------------------------------------------------------------------


def vector(*samples):
    return [{"metric": labels, "value": [NOW_ISH, str(value)]} for labels, value in samples]


@pytest.fixture
def instant(monkeypatch, chart_env):
    calls = []
    answers = {}

    def fake(base_url, query, at):
        calls.append({"base_url": base_url, "query": query, "at": at})
        result = answers.get(query, [])
        if isinstance(result, Exception):
            raise result
        return result

    monkeypatch.setattr(charts, "_query_instant", fake)
    fake.calls = calls
    fake.answers = answers
    return fake


def run_category(scope, **arguments):
    return make_category_chart_tool(scope)(**arguments)


def test_horizontal_bars_rank_the_categories_and_keep_a_table_for_the_csv(instant):
    instant.answers["calls"] = vector(({"caller": "prime"}, 10.04), ({"caller": "incident_manager"}, 0), ({"caller": "kubernetes"}, 4))
    scope = scope_for_tests()
    text = run_category(scope, queries=["calls"], title="Delegations per caller, 3 h")
    [chart] = scope.charts
    assert chart["type"] == "category_chart" and chart["chart_type"] == "hbar" and chart["as_of"].endswith("Z")
    [trace] = chart["figure"]["data"]
    assert trace["type"] == "bar" and trace["orientation"] == "h"
    assert trace["y"] == ["prime", "kubernetes", "incident_manager"] and trace["x"] == [10.04, 4.0, 0.0]
    assert chart["figure"]["layout"]["yaxis"]["autorange"] == "reversed"
    assert chart["table"] == {"columns": ["name", "value"], "rows": [["prime", 10.04], ["kubernetes", 4.0], ["incident_manager", 0.0]]}
    assert chart["height"] >= 240 and chart["queries"] == ["calls"]
    assert text.startswith("CHART_READY id=c1 | hbar as of ") and "- prime: 10.04" in text and "<<<CHART:c1>>>" in text
    assert instant.calls[0]["base_url"] == "http://prom.test:9090"


def test_vertical_bars_group_several_queries_and_scale_the_unit(instant):
    mib = 1024 * 1024
    instant.answers["usage"] = vector(({"pod": "a"}, 200 * mib), ({"pod": "b"}, 100 * mib))
    instant.answers["limit"] = vector(({"pod": "a"}, 512 * mib), ({"pod": "b"}, 256 * mib))
    scope = scope_for_tests()
    run_category(scope, queries=["usage", "limit"], chart_type="bar", unit="bytes", labels=["usage", "limit"])
    [chart] = scope.charts
    usage, limit = chart["figure"]["data"]
    assert chart["unit"] == "MiB" and usage["x"] == ["a", "b"] and usage["y"] == [200.0, 100.0] and limit["y"] == [512.0, 256.0]
    assert [usage["name"], limit["name"]] == ["usage", "limit"] and chart["figure"]["layout"]["showlegend"] is True
    assert chart["table"]["columns"] == ["name", "usage (MiB)", "limit (MiB)"]


def test_top_n_keeps_the_largest_categories_and_says_what_was_left_out(instant):
    instant.answers["q"] = vector(*[({"pod": f"p{index}"}, index) for index in range(1, 6)])
    scope = scope_for_tests()
    text = run_category(scope, queries=["q"], top_n=2)
    assert scope.charts[0]["figure"]["data"][0]["y"] == ["p5", "p4"]
    assert "3 more categories were left out (top_n=2" in text
    run_category(scope, queries=["q"], top_n=1000)
    assert len(scope.charts[1]["figure"]["data"][0]["y"]) == 5


def test_a_pie_groups_the_tail_into_other_and_a_donut_has_a_hole(instant):
    instant.answers["q"] = vector(*[({"ns": f"n{index}"}, index) for index in range(1, 11)])
    scope = scope_for_tests()
    text = run_category(scope, queries=["q"], chart_type="pie", title="share")
    run_category(scope, queries=["q"], chart_type="donut")
    pie, donut = (chart["figure"]["data"][0] for chart in scope.charts)
    assert pie["type"] == "pie" and len(pie["labels"]) == 8 and pie["labels"][0] == "n10" and pie["labels"][-1] == "other (3)"
    assert pie["values"][-1] == 6 and sum(pie["values"]) == 55
    assert pie["hole"] == 0 and donut["hole"] == 0.55
    assert "- n10: 10 (18%)" in text


@pytest.mark.parametrize("arguments, expected", [
    ({"queries": ["a", "b"], "chart_type": "pie"}, "takes 1 PromQL"),
    ({"queries": ["a"], "chart_type": "scatter"}, "takes 2 PromQL"),
    ({"queries": ["a", "b", "c"], "chart_type": "gauge"}, "takes 1 to 2"),
    ({"queries": ["a"], "chart_type": "radar"}, "chart_type must be one of"),
    ({"queries": ["a"], "top_n": "many"}, "top_n must be a number"),
    ({"queries": []}, "between 1 and 4"),
    ({"queries": ["a"], "unit": "furlongs"}, "unit must be one of"),
])
def test_category_charts_reject_arguments_the_model_can_fix(instant, arguments, expected):
    text = run_category(scope_for_tests(), **arguments)
    assert text.startswith("ERROR:") and expected in text and instant.calls == []


def test_a_pie_refuses_negative_values_and_all_zero(instant):
    instant.answers["neg"] = vector(({"a": "x"}, -1), ({"a": "y"}, 2))
    instant.answers["zero"] = vector(({"a": "x"}, 0), ({"a": "y"}, 0))
    assert "not negative" in run_category(scope_for_tests(), queries=["neg"], chart_type="pie")
    assert "nothing to show" in run_category(scope_for_tests(), queries=["zero"], chart_type="pie")


def test_a_gauge_shows_a_value_against_its_limit_or_a_percentage(instant):
    mib = 1024 * 1024
    instant.answers["use"] = vector(({"pod": "api-0"}, 300 * mib))
    instant.answers["limit"] = vector(({"pod": "api-0"}, 400 * mib))
    instant.answers["pct"] = vector(({"pod": "api-0"}, 42))
    scope = scope_for_tests()
    text = run_category(scope, queries=["use", "limit"], chart_type="gauge", unit="bytes", title="memory")
    run_category(scope, queries=["pct"], chart_type="gauge", unit="percent")
    first, second = (chart["figure"]["data"][0] for chart in scope.charts)
    assert first["type"] == "indicator" and first["value"] == 300.0 and first["gauge"]["axis"]["range"] == [0, 400.0]
    assert first["gauge"]["threshold"]["value"] == 400.0 and "- api-0: 300 of 400 MiB (75%)" in text
    assert second["value"] == 42.0 and second["gauge"]["axis"]["range"] == [0, 100.0]
    assert scope.charts[0]["table"]["columns"] == ["name", "value (MiB)", "limit (MiB)", "used"]


def test_a_gauge_needs_a_limit_and_a_value_over_the_limit_stretches_the_axis(instant):
    instant.answers["v"] = vector(({}, 120))
    assert "needs a limit" in run_category(scope_for_tests(), queries=["v"], chart_type="gauge", unit="cores")
    instant.answers["lim"] = vector(({}, 100))
    scope = scope_for_tests()
    run_category(scope, queries=["v", "lim"], chart_type="gauge", unit="cores")
    assert scope.charts[0]["figure"]["data"][0]["gauge"]["axis"]["range"][1] == pytest.approx(126.0)
    instant.answers["two"] = vector(({"pod": "a"}, 1), ({"pod": "b"}, 2))
    instant.answers["lims"] = vector(({"pod": "z"}, 4), ({"pod": "y"}, 4))
    assert "no value for" in run_category(scope_for_tests(), queries=["two", "lims"], chart_type="gauge", unit="cores")


def test_a_scatter_joins_two_queries_on_their_labels_with_a_unit_per_axis(instant):
    mib = 1024 * 1024
    instant.answers["cpu"] = vector(({"pod": "a"}, 0.5), ({"pod": "b"}, 1.5), ({"pod": "c"}, 2.5))
    instant.answers["mem"] = vector(({"pod": "a"}, 100 * mib), ({"pod": "b"}, 300 * mib), ({"pod": "d"}, 900 * mib))
    scope = scope_for_tests()
    text = run_category(scope, queries=["cpu", "mem"], chart_type="scatter", unit="cores", second_unit="bytes", labels=["CPU", "Memory"])
    [chart] = scope.charts
    [trace] = chart["figure"]["data"]
    assert trace["type"] == "scatter" and trace["text"] == ["b", "a"] and trace["x"] == [1.5, 0.5] and trace["y"] == [300.0, 100.0]
    layout = chart["figure"]["layout"]
    assert layout["xaxis"]["title"]["text"] == "CPU (cores)" and layout["yaxis"]["title"]["text"] == "Memory (MiB)"
    assert chart["table"]["columns"] == ["name", "CPU (cores)", "Memory (MiB)"] and "2 points" in text
    instant.answers["other"] = vector(({"node": "n1"}, 1))
    assert "share no label set" in run_category(scope_for_tests(), queries=["cpu", "other"], chart_type="scatter")


def test_category_charts_report_no_data_and_failures_and_share_the_per_request_limit(instant, prometheus):
    scope = scope_for_tests()
    assert run_category(scope, queries=["missing"]).startswith("NO_DATA") and scope.charts == []
    instant.answers["bad"] = ChartError("Prometheus rejected the query (HTTP 400): parse error")
    assert run_category(scope, queries=["bad"]) == "ERROR: Prometheus rejected the query (HTTP 400): parse error"
    instant.answers["q"] = vector(({"a": "x"}, 1))
    prometheus.answers["r"] = [series({}, [1, 2])]
    assert run(scope, queries=["r"]).startswith("CHART_READY id=c1")
    assert run_category(scope, queries=["q"]).startswith("CHART_READY id=c2")
    assert run_category(scope, queries=["q"]).startswith("CHART_READY id=c3")
    assert run_category(scope, queries=["q"]).startswith("ERROR: at most 3 charts")


def test_category_labels_are_cleaned_and_an_exhausted_deadline_is_an_error(instant):
    instant.answers["q"] = vector(({"pod": "<img src=x onerror=alert(1)>"}, 2), ({"pod": "ok"}, 1))
    scope = scope_for_tests()
    run_category(scope, queries=["q"], title="<b>x</b> & y")
    chart = scope.charts[0]
    assert "<" not in chart["title"] and all("<" not in name and ">" not in name for name in chart["figure"]["data"][0]["y"])
    expired = RequestScope(endpoint="test", profile="chat", deadline_seconds=0.0)
    assert run_category(expired, queries=["q"]).startswith("ERROR: the request time budget")


def test_instant_queries_accept_scalars_and_refuse_other_result_types(monkeypatch, chart_env):
    answers = {"status": "success", "data": {"resultType": "scalar", "result": [NOW_ISH, "7"]}}
    monkeypatch.setattr(charts, "_get_json", lambda url: answers)
    assert charts._vector(charts._query_instant("http://prom", "vector(7)", NOW_ISH)) == {frozenset(): 7.0}
    answers["data"] = {"resultType": "matrix", "result": []}
    with pytest.raises(ChartError, match="instant vector"):
        charts._query_instant("http://prom", "x[5m]", NOW_ISH)


@pytest.mark.parametrize("answer, expected", [
    ("text <<<CHART:c1>>> more", "text <<<CHART:c1>>> more"),
    ("text <<<CHART:c9>>> more", "text  more\n\n<<<CHART:c1>>>"),
    ("one <<<CHART:c1>>> two <<<CHART:c1>>>", "one <<<CHART:c1>>> two"),
    ("no marker at all", "no marker at all\n\n<<<CHART:c1>>>"),
])
def test_markers_are_validated_and_missing_ones_appended(answer, expected):
    assert resolve_chart_markers(answer, [{"id": "c1"}]) == expected


def test_markers_without_any_chart_are_dropped_and_history_stays_readable():
    assert resolve_chart_markers("a\n\n<<<CHART:c1>>>\n\nb", []) == "a\n\nb"
    assert strip_chart_markers("see <<<CHART:c1>>>") == "see [chart shown to the user]"


class _PrometheusStub(BaseHTTPRequestHandler):
    seen = []

    def do_GET(self):  # noqa: N802 - http.server API
        type(self).seen.append(self.path)
        if "bad" in self.path:
            body, code = {"status": "error", "errorType": "bad_data", "error": "parse error at char 3"}, 400
        elif "vector" in self.path:
            body, code = {"status": "success", "data": {"resultType": "vector", "result": []}}, 200
        else:
            body, code = {"status": "success", "data": {"resultType": "matrix", "result": [series({"pod": "p"}, [1, 2])]}}, 200
        raw = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *_args):
        pass


@pytest.fixture
def prometheus_http():
    _PrometheusStub.seen = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _PrometheusStub)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def test_the_real_http_path_encodes_the_query_and_surfaces_prometheus_errors(prometheus_http):
    rows = charts._query_range(prometheus_http, 'sum(rate(x{pod="a b"}[5m]))', 100.0, 400.0, 60)
    assert rows[0]["metric"] == {"pod": "p"}
    path = _PrometheusStub.seen[0]
    assert path.startswith("/api/v1/query_range?") and "step=60" in path and "start=100.000" in path
    assert "a+b" in path or "a%20b" in path
    with pytest.raises(ChartError, match="HTTP 400.*parse error at char 3"):
        charts._query_range(prometheus_http, "bad", 100.0, 400.0, 60)
    with pytest.raises(ChartError, match="range vector"):
        charts._query_range(prometheus_http, "vector", 100.0, 400.0, 60)


def test_an_unreachable_prometheus_is_a_chart_error():
    with pytest.raises(ChartError, match="could not be reached"):
        charts._query_range("http://127.0.0.1:9", "up", 1.0, 2.0, 15)


def test_the_chart_tool_is_bound_to_the_prometheus_agent_only_and_flows_to_the_scope(world, chart_env, prometheus):
    prometheus.answers["mem"] = [series({"pod": "api-0"}, [1, 2, 3])]
    world.scripts = {
        "Prime Agent": [[("ask_prometheus_agent", {"task": "chart api memory"})], "Here it is.\n<<<CHART:c1>>>"],
        "Prometheus Agent": [
            [(TOOL_NAME, {"queries": ["mem"], "title": "api memory", "unit": "count"})],
            "STATUS: ok\nMemory stayed flat.\n<<<CHART:c1>>>",
        ],
    }
    scope = world.scope("chat")
    answer = prime_chat("Show the memory history of api-0 over the last 6 hours", scope=scope)
    assert "<<<CHART:c1>>>" in answer
    assert TOOL_NAME in world.prompt_of("Prometheus Agent")["tools"]
    assert [chart["id"] for chart in scope.charts] == ["c1"]
    assert "Tool-call budget" in world.prompt_of("Prometheus Agent")["system_prompt"]
    assert all(TOOL_NAME not in entry["tools"] for entry in world.log if entry["agent"] != "Prometheus Agent")


def test_the_chart_tool_is_absent_when_charts_are_off(world, monkeypatch):
    monkeypatch.delenv("CHARTS_ENABLED", raising=False)
    world.scripts = {"Prometheus Agent": ["STATUS: ok"], "Prime Agent": [[("ask_prometheus_agent", {"task": "cpu"})], "done"]}
    prime_chat("cpu history", scope=world.scope("chat"))
    assert TOOL_NAME not in world.prompt_of("Prometheus Agent")["tools"]


def test_restricted_lookup_workflows_never_get_the_chart_tool(world, chart_env):
    world.scripts = {
        "Prometheus Agent": [[("query", {"query": "restarts"})], '{"status":"none","containers":[],"gaps":[]}'],
    }
    prime_chat("List pods with restarts across the whole cluster in the last hour", scope=world.scope("chat"))
    assert world.prompt_of("Prometheus Agent")["tools"] == ["query"]


def test_namespace_usage_graph_keeps_nine_namespaces_and_separates_units(world, instant):
    instant.answers[charts._NAMESPACE_CPU] = vector(*[({"namespace": f"ns{i}"}, i / 100) for i in range(9)])
    instant.answers[charts._NAMESPACE_MEMORY] = vector(*[({"namespace": f"ns{i}"}, i * 2**20) for i in range(9)])
    scope = world.scope("chat")
    scope.user_question = "give me cpu and memory usage by namespace in graph"
    answer = prime_chat("question with extra history", scope=scope)
    assert not world.log and len(instant.calls) == 2 and instant.calls[0]["at"] == instant.calls[1]["at"]
    cpu, memory = scope.charts
    assert cpu["unit"] == "cores" and memory["unit"] == "MiB"
    assert all(len(c["table"]["rows"]) == 9 and c["chart_type"] == "hbar" for c in scope.charts)
    assert "<<<CHART:c1>>>" in answer and "<<<CHART:c2>>>" in answer


def test_namespace_usage_graph_keeps_partial_results_and_respects_disabled_agent(world, instant, monkeypatch):
    instant.answers[charts._NAMESPACE_CPU] = ChartError("failed")
    instant.answers[charts._NAMESPACE_MEMORY] = vector(({"namespace": "api"}, 100))
    question = "Show CPU and memory usage per namespace as a chart"
    answer = prime_chat(question, scope=world.scope("chat"))
    assert "could not be retrieved" in answer and "<<<CHART:c1>>>" in answer
    monkeypatch.setenv("MULTI_AGENT_DISABLED", "prometheus")
    world.scripts = {"Prime Agent": ["normal routing"]}
    assert prime_chat(question, scope=world.scope("chat")) == "normal routing"
    assert len(instant.calls) == 2


def test_namespace_history_graph_preserves_requested_window(world, instant):
    world.scripts = {"Prime Agent": ["normal routing"]}
    assert prime_chat("graph CPU and memory usage by namespace over 6 hours", scope=world.scope("chat")) == "normal routing"
    assert not instant.calls


def test_namespace_graph_obeys_request_wide_budget(world, instant, monkeypatch):
    monkeypatch.setenv("REQUEST_MAX_TOOL_CALLS", "1")
    instant.answers[charts._NAMESPACE_CPU] = vector(({"namespace": "api"}, 0.1))
    scope = world.scope("chat")
    answer = prime_chat("Graph CPU and memory usage by namespace", scope=scope)
    assert len(instant.calls) == len(scope.charts) == 1
    assert "request budget" in answer and "<<<CHART:c1>>>" in answer
