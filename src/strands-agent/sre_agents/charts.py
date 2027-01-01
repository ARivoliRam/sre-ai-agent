"""Prometheus range queries turned into Plotly figures.

The model only supplies PromQL, a window and a unit. It gets back a short summary and a `<<<CHART:id>>>` marker;
the figure itself travels through RequestScope.charts to the API response, so no data points are ever resent as tokens.
"""

from __future__ import annotations

import json
import math
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any

from strands import tool

from .config import load_settings
from .scope import RequestScope
from .telemetry import log, span, telemetry

try:
    import plotly.graph_objects as go
except ImportError:  # image built without the plotly wheel
    go = None

TOOL_NAME = "generate_timeseries_chart_payload"
MARKER = re.compile(r"<<<CHART:([A-Za-z0-9_-]{1,32})>>>")

_MAX_QUERIES = 4
_MAX_QUERY_CHARS = 2000
_MIN_MINUTES = 5
_MAX_MINUTES = 7 * 24 * 60
_CHART_TYPES = ("line", "area", "stacked_area", "bar", "stacked_bar", "heatmap", "histogram")
_BAR_TYPES = ("bar", "stacked_bar")
_AREA_TYPES = ("area", "stacked_area")
_CATEGORY_TYPES = ("hbar", "bar", "pie", "donut", "gauge", "scatter")
CATEGORY_TOOL_NAME = "generate_category_chart_payload"
_MAX_BUCKETS = 40
_MAX_HEATMAP_CELLS = 8000
_DEFAULT_TOP_N = 10
_MAX_TOP_N = 25
_MAX_PIE_SLICES = 8
_MAX_SCATTER_POINTS = 100
_MAX_GAUGES = 4
_DEFAULT_BARS = 48
_MAX_BARS = 100
_NICE_STEPS = (15, 30, 60, 120, 300, 600, 900, 1200, 1800, 3600, 7200, 10800, 14400, 21600, 28800, 43200, 86400)
_TIMEOUT_SECONDS = 15
_RESPONSE_LIMIT = 4_000_000
_PAYLOAD_LIMIT = 400_000
_NAME_CHARS = 80
_BINARY_PREFIXES = ("", "Ki", "Mi", "Gi", "Ti")
_UNIT_LABELS = {
    "percent": "%",
    "cores": "cores",
    "seconds": "s",
    "requests_per_second": "req/s",
    "count": "",
    "none": "",
}
_COLORWAY = ["#11b0b6", "#4c8bf5", "#f2a93b", "#e5594f", "#9a6fe0", "#3fb27f", "#d46ba3", "#8d99a6"]
# Empty cells fade into the page background in both themes; busy cells go teal and then amber.
_HEAT_SCALE = [[0.0, "rgba(17,176,182,0.07)"], [0.5, "#11b0b6"], [1.0, "#f2a93b"]]


class ChartError(Exception):
    """A problem the model can fix by changing its arguments."""


def charts_available() -> bool:
    settings = load_settings()
    return go is not None and settings.charts_enabled and settings.prometheus_url.startswith(("http://", "https://"))


def charts_status() -> dict[str, Any]:
    settings = load_settings()
    if not settings.charts_enabled:
        return {"enabled": False, "reason": "CHARTS_ENABLED is not true"}
    if go is None:
        return {"enabled": False, "reason": "the plotly package is not installed in this image"}
    if not settings.prometheus_url.startswith(("http://", "https://")):
        return {"enabled": False, "reason": "PROMETHEUS_URL is not set"}
    return {"enabled": True, "max_series": settings.chart_max_series, "max_points": settings.chart_max_points}


def resolve_chart_markers(answer: str, charts: list[dict[str, Any]]) -> str:
    """Keep each marker that names a real chart once, drop invented or repeated ones, and append any chart left unplaced."""
    known = {chart["id"] for chart in charts}
    placed: set[str] = set()
    removed = False

    def keep(match: re.Match[str]) -> str:
        nonlocal removed
        chart_id = match.group(1)
        if chart_id in known and chart_id not in placed:
            placed.add(chart_id)
            return match.group(0)
        removed = True
        return ""

    text = MARKER.sub(keep, answer)
    if removed:
        text = re.sub(r"\n{3,}", "\n\n", text).strip()
    unplaced = [chart["id"] for chart in charts if chart["id"] not in placed]
    return text + "".join(f"\n\n<<<CHART:{chart_id}>>>" for chart_id in unplaced)


def strip_chart_markers(text: str) -> str:
    return MARKER.sub("[chart shown to the user]", text)


def _clean(text: Any, limit: int = _NAME_CHARS) -> str:
    # Plotly renders a subset of HTML in names and titles, and label values come from workloads.
    cleaned = re.sub(r"[<>&\x00-\x1f]", " ", str(text))
    cleaned = " ".join(cleaned.split())
    return cleaned if len(cleaned) <= limit else cleaned[: limit - 1] + "\u2026"


def _nice_step(raw: float) -> int:
    for step in _NICE_STEPS:
        if step >= raw:
            return step
    return int(math.ceil(raw))


def _get_json(url: str) -> dict[str, Any]:
    request = urllib.request.Request(url, headers={"Accept": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=_TIMEOUT_SECONDS) as response:  # noqa: S310 - scheme checked in charts_available
            body = response.read(_RESPONSE_LIMIT + 1)
    except urllib.error.HTTPError as exc:
        try:
            detail = json.loads(exc.read(20_000)).get("error", "")
        except (ValueError, AttributeError):
            detail = ""
        raise ChartError(f"Prometheus rejected the query (HTTP {exc.code}): {_clean(detail, 300) or exc.reason}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ChartError(f"Prometheus could not be reached: {_clean(getattr(exc, 'reason', exc), 200)}") from exc
    if len(body) > _RESPONSE_LIMIT:
        raise ChartError("Prometheus returned too much data; shorten the window or aggregate with sum by (...)")
    try:
        return json.loads(body)
    except ValueError as exc:
        raise ChartError("Prometheus returned a response that is not JSON") from exc


def _query_range(base_url: str, query: str, start: float, end: float, step: int) -> list[dict[str, Any]]:
    params = urllib.parse.urlencode({"query": query, "start": f"{start:.3f}", "end": f"{end:.3f}", "step": str(step)})
    payload = _get_json(f"{base_url}/api/v1/query_range?{params}")
    if payload.get("status") != "success":
        raise ChartError(f"Prometheus rejected the query: {_clean(payload.get('error', 'unknown error'), 300)}")
    data = payload.get("data") or {}
    if data.get("resultType") != "matrix":
        raise ChartError("The query did not return a range vector; use an instant-vector PromQL expression")
    return list(data.get("result") or [])


def _finite(raw: Any) -> float | None:
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return None
    return value if math.isfinite(value) else None


def _as_int(raw: Any, default: int, name: str) -> int:
    if raw in (None, ""):
        return default
    try:
        return int(float(raw))
    except (TypeError, ValueError) as exc:
        raise ChartError(f"{name} must be a number") from exc


def _series_names(results: list[dict[str, Any]], label: str, prefix: str) -> list[str]:
    label_sets = [{k: v for k, v in (r.get("metric") or {}).items() if k != "__name__"} for r in results]
    common: dict[str, str] = {}
    if len(label_sets) > 1:
        common = {k: v for k, v in label_sets[0].items() if all(other.get(k) == v for other in label_sets[1:])}
    names = []
    for labels in label_sets:
        if len(label_sets) == 1 and label:
            names.append(_clean(label))
            continue
        distinct = {k: v for k, v in labels.items() if k not in common}
        if len(distinct) == 1:
            part = next(iter(distinct.values()))
        else:
            part = ", ".join(f"{k}={v}" for k, v in distinct.items())
        lead = label or prefix
        names.append(_clean(f"{lead} \u00b7 {part}" if part and lead else part or lead or "value"))
    seen: dict[str, int] = {}
    for index, name in enumerate(names):
        seen[name] = seen.get(name, 0) + 1
        if seen[name] > 1:
            names[index] = f"{name} ({seen[name]})"
    return names


def _display_scale(unit: str, peak: float) -> tuple[float, str]:
    if unit in ("bytes", "bytes_per_second"):
        base = "B" if unit == "bytes" else "B/s"
        index = 0
        if peak >= 1:
            index = min(len(_BINARY_PREFIXES) - 1, int(math.log(peak, 1024)))
        return float(1024**index), f"{_BINARY_PREFIXES[index]}{base}"
    return 1.0, _UNIT_LABELS.get(unit, "")


def _num(value: float) -> str:
    return f"{value:.4g}"


def _build_figure(
    series: list[dict[str, Any]],
    title: str,
    unit_label: str,
    non_negative: bool,
    bar_period_ms: int | None = None,
    chart_type: str = "line",
) -> dict[str, Any]:
    bars = bar_period_ms is not None
    area = chart_type in _AREA_TYPES
    yaxis: dict[str, Any] = {"zeroline": False, "showgrid": True, "rangemode": "tozero" if non_negative or bars or area else "normal"}
    if unit_label:
        yaxis["title"] = {"text": unit_label}
    xaxis: dict[str, Any] = {"type": "date", "showgrid": True, "zeroline": False}
    if bars and max(len(item["x"]) for item in series) <= 12:
        # Few bars: a tick at every bucket boundary (steps divide a day, so these are round UTC times) shows which hours a bar covers.
        xaxis["dtick"] = bar_period_ms
    figure = go.Figure(
        layout={
            "template": "none",
            "paper_bgcolor": "rgba(0,0,0,0)",
            "plot_bgcolor": "rgba(0,0,0,0)",
            "colorway": _COLORWAY,
            "margin": {"l": 56, "r": 16, "t": 44 if title else 16, "b": 44},
            "hovermode": "x unified",
            "showlegend": len(series) > 1,
            "legend": {"orientation": "h", "yanchor": "top", "y": -0.18, "x": 0},
            "xaxis": xaxis,
            "yaxis": yaxis,
        }
    )
    if bars:
        figure.update_layout(barmode="stack" if chart_type == "stacked_bar" else "group", bargap=0.15, bargroupgap=0.05)
    if title:
        figure.update_layout(title={"text": title, "x": 0, "xanchor": "left", "font": {"size": 14}})
    hover = f"%{{y:.4g}} {unit_label}<extra></extra>" if unit_label else "%{y:.4g}<extra></extra>"
    for item in series:
        if bars:
            # x is the start of each interval; Plotly draws a period bar from x to x + period when aligned to "middle".
            figure.add_trace(
                go.Bar(
                    x=item["x"], y=item["y"], name=item["name"], xperiod=bar_period_ms, xperiodalignment="middle",
                    hovertemplate=hover,
                )
            )
        else:
            fill: dict[str, Any] = {}
            if chart_type == "stacked_area":
                fill["stackgroup"] = "one"
            elif chart_type == "area":
                fill["fill"] = "tozeroy"
            figure.add_trace(
                go.Scatter(
                    x=item["x"], y=item["y"], name=item["name"], mode="lines", connectgaps=False,
                    line={"width": 1.8}, hovertemplate=hover, **fill,
                )
            )
    return json.loads(figure.to_json())


def _iso(seconds: float) -> str:
    return datetime.fromtimestamp(seconds, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _generate(
    scope: RequestScope,
    queries: list[str],
    title: str,
    unit: str,
    range_minutes: int,
    step_seconds: int,
    labels: list[str] | None,
    chart_type: str = "line",
) -> str:
    settings = load_settings()
    if scope.wrapping_up():
        raise ChartError("the request time budget is exhausted - answer with what you already have")
    cleaned = [str(query).strip() for query in (queries or []) if str(query).strip()]
    if not 1 <= len(cleaned) <= _MAX_QUERIES:
        raise ChartError(f"pass between 1 and {_MAX_QUERIES} PromQL expressions in `queries`")
    if any(len(query) > _MAX_QUERY_CHARS for query in cleaned):
        raise ChartError(f"each query must be at most {_MAX_QUERY_CHARS} characters")
    unit = _check_unit(unit)
    chart_type = (chart_type or "line").strip().lower()
    if chart_type not in _CHART_TYPES:
        raise ChartError(
            f"chart_type must be one of: {', '.join(_CHART_TYPES)}. For a ranking, a share, a gauge or a scatter of values at one "
            f"moment use {CATEGORY_TOOL_NAME} instead"
        )
    bars = chart_type in _BAR_TYPES

    requested_minutes = _as_int(range_minutes, 360, "range_minutes")
    minutes = min(max(requested_minutes, _MIN_MINUTES), _MAX_MINUTES)
    requested_step = _as_int(step_seconds, 0, "step_seconds")
    end = time.time()
    step_note = ""
    if bars:
        wanted = requested_step or math.ceil(minutes * 60 / _DEFAULT_BARS)
        step = _nice_step(max(wanted, math.ceil(minutes * 60 / _MAX_BARS), 15))
        if requested_step and step != requested_step:
            step_note = f" (step changed from {requested_step}s to {step}s: bar steps are rounded to a standard size and capped at {_MAX_BARS} bars)"
        # Whole buckets on round UTC boundaries (:00, :30 for a 30 minute step); the still-open bucket is left out.
        end = math.floor(end / step) * step
        start = end - math.ceil(minutes * 60 / step) * step
        query_start = start + step
    else:
        start = end - minutes * 60
        query_start = start
        step = _nice_step(max(requested_step, math.ceil(minutes * 60 / settings.chart_max_points), 15))

    series: list[dict[str, Any]] = []
    empty_queries: list[int] = []
    with span("sre_agent.chart.query", {"chart.queries": len(cleaned), "chart.minutes": minutes, "chart.step": step}):
        for index, query in enumerate(cleaned):
            results = _query_range(settings.prometheus_url, query, query_start, end, step)
            label = _clean((labels[index] if labels and index < len(labels) else ""), 40)
            prefix = f"q{index + 1}" if len(cleaned) > 1 else ""
            before = len(series)
            for name, result in zip(_series_names(results, label, prefix), results):
                points = [(float(ts), _finite(raw)) for ts, raw in (result.get("values") or [])]
                if any(value is not None for _, value in points):
                    metric = {k: v for k, v in (result.get("metric") or {}).items() if k != "__name__"}
                    detail = _clean(", ".join(f"{k}={v}" for k, v in metric.items()), 120)
                    series.append({"name": name, "points": points, "detail": detail, "metric": metric})
            if len(series) == before:
                empty_queries.append(index + 1)
    if not series:
        return (
            "NO_DATA: the queries returned no samples in this window. Check the metric name, label values and that the "
            "workload existed and was scraped then (Prometheus keeps only a few days). Do not invent values."
        )
    bucket_mode = chart_type == "heatmap" and all("le" in item["metric"] for item in series)
    series_limit = _MAX_BUCKETS if bucket_mode else settings.chart_max_series
    if len(series) > series_limit:
        hint = "aggregate with sum by (le) (...)" if bucket_mode else "aggregate with sum by (...) or select the top few with topk(...)"
        raise ChartError(f"the queries returned {len(series)} series (limit {series_limit}); {hint}")

    peak = max(abs(value) for item in series for _, value in item["points"] if value is not None)
    divisor, unit_label = _display_scale(unit, peak)
    non_negative = unit != "none" and all(value >= 0 for item in series for _, value in item["points"] if value is not None)
    stats = []
    for item in series:
        values = [None if value is None else value / divisor for _, value in item["points"]]
        # A trailing aggregate stamped at t covers (t - step, t], so a bar is labelled with its interval start.
        shift = step if bars else 0
        item["x"] = [int((ts - shift) * 1000) for ts, _ in item["points"]]
        item["y"] = [None if value is None else float(f"{value:.6g}") for value in values]
        finite = [value for value in item["y"] if value is not None]
        detail = f" [{item['detail']}]" if item["detail"] and item["detail"] != item["name"] else ""
        stats.append(
            f"- {item['name']}{detail}: min {_num(min(finite))} | avg {_num(sum(finite) / len(finite))} | "
            f"max {_num(max(finite))} | last {_num(finite[-1])}"
        )

    chart_title = _clean(title, 120)
    if bucket_mode:
        figure, stats, unit_label = _bucket_heatmap(series, unit, chart_title)
    elif chart_type == "heatmap":
        figure = _series_heatmap(series, chart_title, unit_label, non_negative)
    elif chart_type == "histogram":
        figure = _histogram_figure(series, chart_title, unit_label)
    else:
        figure = _build_figure(series, chart_title, unit_label, non_negative, step * 1000 if bars else None, chart_type)
    payload = {
        "type": "timeseries_chart",
        "chart_type": chart_type,
        "title": chart_title,
        "unit": unit_label,
        "window": {"start": _iso(start), "end": _iso(end), "step_seconds": step},
        "queries": [_clean(query, 300) for query in cleaned],
        "figure": figure,
    }
    if len(json.dumps(payload, separators=(",", ":"))) > _PAYLOAD_LIMIT:
        raise ChartError("the chart would be too large; shorten the window or aggregate the series")
    chart_id = scope.add_chart(payload, settings.chart_max_per_request)
    if chart_id is None:
        raise ChartError(f"at most {settings.chart_max_per_request} charts per request; describe the rest in text")

    log("chart_generated", id=chart_id, chart_type=chart_type, series=len(series), points=max(len(item["x"]) for item in series), step=step, minutes=minutes)
    clamped = " (window limited to 7 days)" if requested_minutes > _MAX_MINUTES else ""
    unit_text = f" | unit {unit_label}" if unit_label else ""
    shape = ""
    if bars:
        shape = f" | bars: one per {step}s interval, labelled by interval start{step_note}"
    elif chart_type in _AREA_TYPES:
        shape = f" | {chart_type.replace('_', ' ')}"
    elif bucket_mode:
        shape = " | heatmap: one row per histogram bucket, hotter cells hold more samples"
    elif chart_type == "heatmap":
        shape = " | heatmap: one row per series, hotter cells are higher values"
    elif chart_type == "histogram":
        shape = " | histogram of the sampled values"
    missing = [f"No samples for query {number}." for number in empty_queries]
    return "\n".join(
        [
            f"CHART_READY id={chart_id} | {_iso(start)} to {_iso(end)} ({minutes} min{clamped}) step {step}s{unit_text}{shape} | {len(series)} series",
            *stats,
            *missing,
            f"Put <<<CHART:{chart_id}>>> on its own line in your reply, then at most 3 sentences on what the chart shows "
            "(peak, trend, anything unusual). No table, no list of data points.",
        ]
    )


def _check_unit(unit: str) -> str:
    unit = (unit or "none").strip().lower()
    if unit not in _UNIT_LABELS and unit not in ("bytes", "bytes_per_second"):
        raise ChartError("unit must be one of: bytes, bytes_per_second, percent, cores, seconds, requests_per_second, count, none")
    return unit


def _new_figure(title: str, *, legend: bool, left: int = 56, right: int = 16, hovermode: str = "closest", **extra: Any) -> Any:
    figure = go.Figure(
        layout={
            "template": "none",
            "paper_bgcolor": "rgba(0,0,0,0)",
            "plot_bgcolor": "rgba(0,0,0,0)",
            "colorway": _COLORWAY,
            "margin": {"l": left, "r": right, "t": 44 if title else 16, "b": 44},
            "hovermode": hovermode,
            "showlegend": legend,
            "legend": {"orientation": "h", "yanchor": "top", "y": -0.18, "x": 0},
            **extra,
        }
    )
    if title:
        figure.update_layout(title={"text": title, "x": 0, "xanchor": "left", "font": {"size": 14}})
    return figure


def _heatmap_figure(
    times: list[int], rows: list[str], z: list[list[float | None]], title: str, value_label: str, non_negative: bool
) -> dict[str, Any]:
    figure = _new_figure(
        title, legend=False, left=76, xaxis={"type": "date", "showgrid": False}, yaxis={"type": "category", "automargin": True, "showgrid": False}
    )
    figure.add_trace(
        go.Heatmap(
            x=times, y=rows, z=z, colorscale=_HEAT_SCALE, zmin=0 if non_negative else None, xgap=1, ygap=1, hoverongaps=False,
            colorbar={"thickness": 12, "title": {"text": value_label}}, hovertemplate="%{y}<br>%{z:.4g}<extra></extra>",
        )
    )
    return json.loads(figure.to_json())


def _series_heatmap(series: list[dict[str, Any]], title: str, unit_label: str, non_negative: bool) -> dict[str, Any]:
    """One row per series, one column per timestamp: many similar series (pods, nodes) at a glance."""
    times = sorted({stamp for item in series for stamp in item["x"]})
    if len(times) * len(series) > _MAX_HEATMAP_CELLS:
        raise ChartError("the heatmap would be too large; shorten the window, use a longer step_seconds or aggregate the series")
    z = []
    for item in series:
        by_time = dict(zip(item["x"], item["y"]))
        z.append([by_time.get(stamp) for stamp in times])
    return _heatmap_figure(times, [item["name"] for item in series], z, title, unit_label, non_negative)


def _bucket_heatmap(series: list[dict[str, Any]], unit: str, title: str) -> tuple[dict[str, Any], list[str], str]:
    """Cumulative `le` series (a Prometheus histogram) as the number of samples per bucket at each timestamp."""
    parsed: list[tuple[float, dict[str, Any]]] = []
    for item in series:
        raw = str(item["metric"].get("le", ""))
        try:
            bound = float("inf") if raw.lower() in ("+inf", "inf") else float(raw)
        except ValueError as exc:
            raise ChartError(f"the le label {raw!r} is not a number; chart the _bucket series of a histogram aggregated with sum by (le)") from exc
        parsed.append((bound, item))
    parsed.sort(key=lambda pair: pair[0])
    finite = [bound for bound, _ in parsed if math.isfinite(bound)]
    divisor, unit_label = _display_scale(unit, max(finite) if finite else 1.0)
    suffix = f" {unit_label}" if unit_label else ""
    times = sorted({ts for _, item in parsed for ts, _ in item["points"]})
    if len(times) * len(parsed) > _MAX_HEATMAP_CELLS:
        raise ChartError("the heatmap would be too large; shorten the window or use a longer step_seconds")
    lookups = [dict(item["points"]) for _, item in parsed]
    rows: list[str] = []
    z: list[list[float | None]] = []
    for index, (bound, _) in enumerate(parsed):
        if math.isfinite(bound):
            rows.append(f"\u2264{_num(bound / divisor)}{suffix}")
        else:
            rows.append(f">{_num(finite[-1] / divisor)}{suffix}" if finite else "all")
        counts: list[float | None] = []
        for ts in times:
            current = lookups[index].get(ts)
            lower = lookups[index - 1].get(ts) if index else 0.0
            counts.append(None if current is None or lower is None else float(f"{max(0.0, current - lower):.6g}"))
        z.append(counts)
    totals = [sum(value for value in row if value is not None) for row in z]
    grand = sum(totals)
    if grand > 0:
        ranked = sorted(zip(rows, totals), key=lambda pair: pair[1], reverse=True)[:5]
        stats = [f"- {name}: {_num(total)} samples ({total / grand:.0%})" for name, total in ranked if total > 0]
    else:
        stats = ["- no samples fell into any bucket in this window"]
    return _heatmap_figure([int(ts * 1000) for ts in times], rows, z, title, "samples", True), stats, unit_label


def _histogram_figure(series: list[dict[str, Any]], title: str, unit_label: str) -> dict[str, Any]:
    many = len(series) > 1
    figure = _new_figure(
        title,
        legend=many,
        xaxis={"showgrid": True, "zeroline": False, **({"title": {"text": unit_label}} if unit_label else {})},
        yaxis={"showgrid": True, "zeroline": False, "title": {"text": "samples"}},
        barmode="overlay",
        bargap=0.05,
    )
    for item in series:
        values = [value for value in item["y"] if value is not None]
        figure.add_trace(
            go.Histogram(x=values, name=item["name"], opacity=0.7 if many else 1.0, hovertemplate="%{x}: %{y} samples<extra></extra>")
        )
    return json.loads(figure.to_json())


def _query_instant(base_url: str, query: str, at: float) -> list[dict[str, Any]]:
    params = urllib.parse.urlencode({"query": query, "time": f"{at:.3f}"})
    payload = _get_json(f"{base_url}/api/v1/query?{params}")
    if payload.get("status") != "success":
        raise ChartError(f"Prometheus rejected the query: {_clean(payload.get('error', 'unknown error'), 300)}")
    data = payload.get("data") or {}
    if data.get("resultType") == "scalar":
        return [{"metric": {}, "value": data.get("result")}]
    if data.get("resultType") != "vector":
        raise ChartError(
            "The query did not return an instant vector; use an expression such as sum by (pod) (...) or increase(x[3h])"
        )
    return list(data.get("result") or [])


def _vector(results: list[dict[str, Any]]) -> dict[frozenset, float]:
    """Finite values of an instant vector, keyed by the labels that identify each series."""
    vector: dict[frozenset, float] = {}
    for result in results:
        pair = result.get("value") or []
        value = _finite(pair[1]) if len(pair) > 1 else None
        if value is not None:
            vector[frozenset((k, v) for k, v in (result.get("metric") or {}).items() if k != "__name__")] = value
    return vector


def _category_names(keys: list[frozenset]) -> list[str]:
    return _series_names([{"metric": dict(key)} for key in keys], "", "")


def _unit_suffix(unit_label: str) -> str:
    return f" ({unit_label})" if unit_label else ""


def _bars_chart(
    vectors: list[dict[frozenset, float]], labels: list[str] | None, horizontal: bool, unit: str, top: int, title: str
) -> dict[str, Any]:
    keys = list(dict.fromkeys(key for vector in vectors for key in vector))
    first = vectors[0]
    keys.sort(key=lambda key: first[key] if key in first else max(vector[key] for vector in vectors if key in vector), reverse=True)
    omitted = max(0, len(keys) - top)
    keys = keys[:top]
    names = _category_names(keys)
    peak = max(abs(vector[key]) for vector in vectors for key in keys if key in vector)
    divisor, unit_label = _display_scale(unit, peak)
    non_negative = all(vector[key] >= 0 for vector in vectors for key in keys if key in vector)
    many = len(vectors) > 1
    series_names = [
        _clean(labels[i], 40) if labels and i < len(labels) and labels[i] else (f"q{i + 1}" if many else "") for i in range(len(vectors))
    ]
    value_axis = {
        "showgrid": True, "zeroline": False, "rangemode": "tozero" if non_negative else "normal",
        **({"title": {"text": unit_label}} if unit_label else {}),
    }
    category_axis: dict[str, Any] = {"showgrid": False, "automargin": True, "type": "category"}
    if horizontal:
        category_axis["autorange"] = "reversed"
    figure = _new_figure(
        title, legend=many, left=120 if horizontal else 56, barmode="group", bargap=0.2,
        xaxis=value_axis if horizontal else category_axis, yaxis=category_axis if horizontal else value_axis,
    )
    hover = f"%{{y}}: %{{x:.4g}}{_unit_suffix(unit_label)}<extra></extra>" if horizontal else f"%{{x}}: %{{y:.4g}}{_unit_suffix(unit_label)}<extra></extra>"
    columns = []
    scaled: list[list[float | None]] = []
    for index, vector in enumerate(vectors):
        values = [float(f"{vector[key] / divisor:.6g}") if key in vector else None for key in keys]
        scaled.append(values)
        columns.append(f"{series_names[index] or 'value'}{_unit_suffix(unit_label)}")
        text = [None if value is None else _num(value) for value in values]
        trace = {"name": series_names[index], "text": text, "textposition": "auto", "hovertemplate": hover}
        figure.add_trace(go.Bar(x=values, y=names, orientation="h", **trace) if horizontal else go.Bar(x=names, y=values, **trace))
    table = {"columns": ["name", *columns], "rows": [[name, *(column[row] for column in scaled)] for row, name in enumerate(names)]}
    stats = []
    for row, name in enumerate(names[:10]):
        parts = [f"{series_names[i] or 'value'}={_num(scaled[i][row])}" for i in range(len(vectors)) if scaled[i][row] is not None]
        stats.append(f"- {name}: " + (", ".join(parts) if many else f"{_num(scaled[0][row])}{' ' + unit_label if unit_label else ''}"))
    if len(names) > 10:
        stats.append(f"- ... {len(names) - 10} more in the chart")
    if omitted:
        stats.append(f"- {omitted} more categories were left out (top_n={top}, at most {_MAX_TOP_N})")
    height = int(min(640, max(240, 110 + 30 * len(keys) * (1 + 0.6 * (len(vectors) - 1))))) if horizontal else None
    return {"figure": figure, "table": table, "stats": stats, "unit": unit_label, "items": len(keys), "height": height}


def _pie_chart(vector: dict[frozenset, float], donut: bool, unit: str, title: str) -> dict[str, Any]:
    items = sorted(vector.items(), key=lambda pair: pair[1], reverse=True)
    if any(value < 0 for _, value in items):
        raise ChartError("a pie needs values that are not negative; use chart_type hbar instead")
    names = _category_names([key for key, _ in items])
    values = [value for _, value in items]
    if len(items) > _MAX_PIE_SLICES:
        kept = _MAX_PIE_SLICES - 1
        names = [*names[:kept], f"other ({len(items) - kept})"]
        values = [*values[:kept], sum(values[kept:])]
    if sum(values) <= 0:
        raise ChartError("every value is zero, so there is nothing to show as a pie")
    divisor, unit_label = _display_scale(unit, max(values))
    shown = [float(f"{value / divisor:.6g}") for value in values]
    total = sum(shown)
    figure = _new_figure(title, legend=True, left=16, right=16)
    figure.update_layout(legend={"orientation": "v", "x": 1.02, "y": 0.5})
    figure.add_trace(
        go.Pie(
            labels=names, values=shown, hole=0.55 if donut else 0, sort=False, direction="clockwise", textinfo="percent",
            textposition="auto", automargin=True,
            marker={"colors": [_COLORWAY[i % len(_COLORWAY)] for i in range(len(names))], "line": {"color": "rgba(0,0,0,0)", "width": 1}},
            hovertemplate=f"%{{label}}: %{{value:.4g}}{_unit_suffix(unit_label)} (%{{percent}})<extra></extra>",
        )
    )
    table = {"columns": ["name", f"value{_unit_suffix(unit_label)}", "share"], "rows": [[n, v, f"{v / total:.1%}"] for n, v in zip(names, shown)]}
    stats = [f"- {n}: {_num(v)}{' ' + unit_label if unit_label else ''} ({v / total:.0%})" for n, v in list(zip(names, shown))[:5]]
    return {"figure": figure, "table": table, "stats": stats, "unit": unit_label, "items": len(names), "height": 300}


def _gauge_chart(vectors: list[dict[frozenset, float]], unit: str, title: str) -> dict[str, Any]:
    values = vectors[0]
    limits = vectors[1] if len(vectors) > 1 else None
    if limits is not None and not limits:
        raise ChartError("the limit query returned no value at this moment")
    points = sorted(values.items(), key=lambda pair: pair[1], reverse=True)[:_MAX_GAUGES]
    names = _category_names([key for key, _ in points])
    pairs: list[tuple[str, float, float]] = []
    for (key, value), name in zip(points, names):
        if limits is not None:
            limit = limits.get(key, next(iter(limits.values())) if len(limits) == 1 else None)
            if limit is None:
                raise ChartError(f"the limit query has no value for {name}; give it the same labels as the first query")
        elif unit == "percent":
            limit = 100.0
        else:
            raise ChartError("a gauge needs a limit: pass the limit as the second query, or use unit percent")
        if limit <= 0:
            raise ChartError(f"the limit for {name} is not positive")
        pairs.append((name, value, limit))
    divisor, unit_label = _display_scale(unit, max(max(abs(value), limit) for _, value, limit in pairs))
    suffix = f" {unit_label}" if unit_label else ""
    figure = _new_figure(title, legend=False, left=24, right=24, grid={"rows": 1, "columns": len(pairs), "pattern": "independent"})
    figure.update_layout(margin={"l": 24, "r": 24, "t": 76, "b": 24})
    rows = []
    stats = []
    for index, (name, value, limit) in enumerate(pairs):
        shown, cap = float(f"{value / divisor:.6g}"), float(f"{limit / divisor:.6g}")
        axis_max = max(cap, shown) * (1.05 if shown > cap else 1.0)
        figure.add_trace(
            go.Indicator(
                mode="gauge+number", value=shown, domain={"row": 0, "column": index},
                title={"text": f"{name} (limit {_num(cap)}{suffix})", "font": {"size": 14}}, number={"suffix": suffix, "valueformat": ".4~g", "font": {"size": 20}},
                gauge={
                    "axis": {"range": [0, axis_max]}, "bar": {"color": _COLORWAY[0]}, "bgcolor": "rgba(0,0,0,0)",
                    "steps": [
                        {"range": [0, cap * 0.7], "color": "rgba(63,178,127,0.28)"},
                        {"range": [cap * 0.7, cap * 0.9], "color": "rgba(242,169,59,0.34)"},
                        {"range": [cap * 0.9, axis_max], "color": "rgba(229,89,79,0.34)"},
                    ],
                    "threshold": {"line": {"color": "#e5594f", "width": 3}, "thickness": 0.8, "value": cap},
                },
            )
        )
        rows.append([name, shown, cap, f"{shown / cap:.0%}"])
        stats.append(f"- {name}: {_num(shown)} of {_num(cap)}{suffix} ({shown / cap:.0%})")
    table = {"columns": ["name", f"value{_unit_suffix(unit_label)}", f"limit{_unit_suffix(unit_label)}", "used"], "rows": rows}
    return {"figure": figure, "table": table, "stats": stats, "unit": unit_label, "items": len(pairs), "height": 260}


def _scatter_chart(
    vectors: list[dict[frozenset, float]], labels: list[str] | None, unit: str, second_unit: str, title: str
) -> dict[str, Any]:
    first, second = vectors
    keys = [key for key in first if key in second]
    if not keys:
        raise ChartError("the two queries share no label set; aggregate both by the same labels, for example sum by (pod)")
    keys.sort(key=lambda key: first[key], reverse=True)
    omitted = max(0, len(keys) - _MAX_SCATTER_POINTS)
    keys = keys[:_MAX_SCATTER_POINTS]
    names = _category_names(keys)
    x_div, x_unit = _display_scale(unit, max(abs(first[key]) for key in keys))
    y_div, y_unit = _display_scale(second_unit, max(abs(second[key]) for key in keys))
    xs = [float(f"{first[key] / x_div:.6g}") for key in keys]
    ys = [float(f"{second[key] / y_div:.6g}") for key in keys]
    x_name = _clean(labels[0], 40) if labels and labels[0] else "first query"
    y_name = _clean(labels[1], 40) if labels and len(labels) > 1 and labels[1] else "second query"
    figure = _new_figure(
        title, legend=False, left=64,
        xaxis={"showgrid": True, "zeroline": False, "title": {"text": f"{x_name}{_unit_suffix(x_unit)}"}},
        yaxis={"showgrid": True, "zeroline": False, "title": {"text": f"{y_name}{_unit_suffix(y_unit)}"}},
    )
    figure.add_trace(
        go.Scatter(
            x=xs, y=ys, text=names, name="", mode="markers+text" if len(keys) <= 12 else "markers", textposition="top center",
            marker={"size": 10, "opacity": 0.85},
            hovertemplate=f"%{{text}}<br>{x_name}: %{{x:.4g}}{x_unit and ' ' + x_unit}<br>{y_name}: %{{y:.4g}}{y_unit and ' ' + y_unit}<extra></extra>",
        )
    )
    table = {"columns": ["name", f"{x_name}{_unit_suffix(x_unit)}", f"{y_name}{_unit_suffix(y_unit)}"], "rows": [[n, x, y] for n, x, y in zip(names, xs, ys)]}
    stats = [f"- {len(keys)} points; {x_name} from {_num(min(xs))} to {_num(max(xs))}{' ' + x_unit if x_unit else ''}; {y_name} from {_num(min(ys))} to {_num(max(ys))}{' ' + y_unit if y_unit else ''}"]
    stats += [f"- {n}: {x_name}={_num(x)}, {y_name}={_num(y)}" for n, x, y in sorted(zip(names, xs, ys), key=lambda row: row[2], reverse=True)[:3]]
    if omitted:
        stats.append(f"- {omitted} more points were left out (at most {_MAX_SCATTER_POINTS})")
    return {"figure": figure, "table": table, "stats": stats, "unit": "", "items": len(keys), "height": 340}


def _generate_category(
    scope: RequestScope,
    queries: list[str],
    title: str,
    chart_type: str,
    unit: str,
    labels: list[str] | None,
    top_n: int,
    second_unit: str,
    *,
    at: float | None = None,
) -> str:
    settings = load_settings()
    if scope.wrapping_up():
        raise ChartError("the request time budget is exhausted - answer with what you already have")
    cleaned = [str(query).strip() for query in (queries or []) if str(query).strip()]
    if not 1 <= len(cleaned) <= _MAX_QUERIES:
        raise ChartError(f"pass between 1 and {_MAX_QUERIES} PromQL expressions in `queries`")
    if any(len(query) > _MAX_QUERY_CHARS for query in cleaned):
        raise ChartError(f"each query must be at most {_MAX_QUERY_CHARS} characters")
    unit = _check_unit(unit)
    second_unit = _check_unit(second_unit or unit)
    chart_type = (chart_type or "hbar").strip().lower()
    if chart_type not in _CATEGORY_TYPES:
        raise ChartError(f"chart_type must be one of: {', '.join(_CATEGORY_TYPES)}. For values over time use generate_timeseries_chart_payload")
    top = max(1, min(_as_int(top_n, _DEFAULT_TOP_N, "top_n"), _MAX_TOP_N))
    low, high = {"pie": (1, 1), "donut": (1, 1), "gauge": (1, 2), "scatter": (2, 2)}.get(chart_type, (1, _MAX_QUERIES))
    if not low <= len(cleaned) <= high:
        count = f"{low}" if low == high else f"{low} to {high}"
        raise ChartError(f"chart_type {chart_type} takes {count} PromQL expression(s) in `queries`, not {len(cleaned)}")

    at = time.time() if at is None else at
    vectors: list[dict[frozenset, float]] = []
    with span("sre_agent.chart.query", {"chart.queries": len(cleaned), "chart.kind": chart_type}):
        for query in cleaned:
            vectors.append(_vector(_query_instant(settings.prometheus_url, query, at)))
    if not vectors[0] or (chart_type == "scatter" and not vectors[1]):
        return (
            "NO_DATA: the query returned no value at this moment. Check the metric name and label values, and that the "
            "workload exists and is scraped. Do not invent values."
        )
    chart_title = _clean(title, 120)
    if chart_type in ("hbar", "bar"):
        result = _bars_chart(vectors, labels, chart_type == "hbar", unit, top, chart_title)
    elif chart_type in ("pie", "donut"):
        result = _pie_chart(vectors[0], chart_type == "donut", unit, chart_title)
    elif chart_type == "gauge":
        result = _gauge_chart(vectors, unit, chart_title)
    else:
        result = _scatter_chart(vectors, labels, unit, second_unit, chart_title)

    payload: dict[str, Any] = {
        "type": "category_chart",
        "chart_type": chart_type,
        "title": chart_title,
        "unit": result["unit"],
        "as_of": _iso(at),
        "queries": [_clean(query, 300) for query in cleaned],
        "table": {"columns": result["table"]["columns"], "rows": result["table"]["rows"][:100]},
        "figure": json.loads(result["figure"].to_json()),
    }
    if result["height"]:
        payload["height"] = result["height"]
    if len(json.dumps(payload, separators=(",", ":"))) > _PAYLOAD_LIMIT:
        raise ChartError("the chart would be too large; aggregate the series or lower top_n")
    chart_id = scope.add_chart(payload, settings.chart_max_per_request)
    if chart_id is None:
        raise ChartError(f"at most {settings.chart_max_per_request} charts per request; describe the rest in text")

    log("chart_generated", id=chart_id, chart_type=chart_type, items=result["items"], kind="category")
    unit_text = f" | unit {result['unit']}" if result["unit"] else ""
    return "\n".join(
        [
            f"CHART_READY id={chart_id} | {chart_type} as of {_iso(at)} (values at that moment){unit_text} | {result['items']} items",
            *result["stats"],
            f"Put <<<CHART:{chart_id}>>> on its own line in your reply, then at most 3 sentences on what the chart shows "
            "(largest, smallest, anything unusual). No table, no list of every value.",
        ]
    )


_CONTAINERS = '{namespace!="",container!="",container!="POD"}'
_NAMESPACE_CPU = f"sum by (namespace) (rate(container_cpu_usage_seconds_total{_CONTAINERS}[5m]))"
_NAMESPACE_MEMORY = f"sum by (namespace) (container_memory_working_set_bytes{_CONTAINERS})"


def namespace_usage(scope: RequestScope) -> str:
    """Draw the same snapshot in two distinct units, with namespaces as categories."""
    at = time.time()
    parts = []
    settings = load_settings()
    scope.workflow = "namespace_usage"
    for query, title, unit in (
        (_NAMESPACE_CPU, "CPU by namespace · 5-minute average", "cores"),
        (_NAMESPACE_MEMORY, "Memory by namespace · working set", "bytes"),
    ):
        if scope.cancelled():
            break
        if len(scope.charts) >= settings.chart_max_per_request:
            parts.append(f"{title} omitted because the chart limit was reached.")
            break
        if scope.wrapping_up() or scope.charge_tool_call() > min(settings.subagent_max_tool_calls, settings.request_max_tool_calls):
            parts.append(f"{title} omitted because the request budget was reached.")
            break
        telemetry().tool_call(agent="prometheus", tool_name=CATEGORY_TOOL_NAME, endpoint=scope.endpoint)
        try:
            result = _generate_category(scope, [query], title, "hbar", unit, None, _MAX_TOP_N, "", at=at)
        except ChartError as exc:
            log("chart_rejected", reason=str(exc)[:200])
            scope.note_tool("prometheus", "error")
            parts.append(f"{title} could not be retrieved.")
            continue
        scope.note_tool("prometheus", "ok")
        scope.note_tool_used("prometheus")
        if result.startswith("NO_DATA"):
            parts.append(f"No samples for {title}.")
            continue
        chart = scope.charts[-1]
        parts.append(f"<<<CHART:{chart['id']}>>>")
        if len(chart["table"]["rows"]) == _MAX_TOP_N:
            parts.append(f"Showing the top {_MAX_TOP_N} namespaces for this metric.")
    return "\n\n".join(parts)


def make_chart_tool(scope: RequestScope) -> Any:
    def generate_timeseries_chart_payload(
        queries: list[str],
        title: str = "",
        unit: str = "none",
        range_minutes: int = 360,
        step_seconds: int = 0,
        labels: list[str] | None = None,
        chart_type: str = "line",
    ) -> str:
        """Draw a line, area, bar, heatmap or histogram chart of Prometheus metrics over a recent time window; it is shown to the user.

        Use it when the user asks for the history, trend, graph or bar chart of a resource. The chart data is fetched and kept
        by the platform, so you receive only a short statistics summary and a chart marker to copy into your reply.

        Args:
            queries: One to four PromQL expressions that return instant vectors, for example usage and limit of the same pod. For bars use a trailing aggregate over the bucket, such as avg_over_time(x[30m]) or increase(x[1h]).
            title: Short chart title, for example "tempo-ingester-0 memory working set".
            unit: One of bytes, bytes_per_second, percent, cores, seconds, requests_per_second, count, none. Percent values must already be 0-100.
            range_minutes: Window ending now, 5 to 10080 minutes (default 360).
            step_seconds: Resolution in seconds; for bars this is the bar width (1800 for 30-minute bars). 0 picks one automatically.
            labels: Optional short legend label per query.
            chart_type: "line" (default) shows how a value changes; "area" fills under the line; "stacked_area" stacks series to show their sum and share over time; "bar" draws one bar per step interval, for example 30-minute averages or restarts per hour; "stacked_bar" stacks the bars of several series; "heatmap" draws one row per series (or, for a histogram's `_bucket` series aggregated with sum by (le) over increase(...), the latency distribution over time); "histogram" shows how the sampled values are distributed. For a ranking, a share of a total, a gauge or a scatter at one moment use generate_category_chart_payload instead.
        """
        try:
            return _generate(scope, queries, title, unit, range_minutes, step_seconds, labels, chart_type)
        except ChartError as exc:
            log("chart_rejected", reason=str(exc)[:200])
            return f"ERROR: {exc}"

    return tool(generate_timeseries_chart_payload)


def make_category_chart_tool(scope: RequestScope) -> Any:
    def generate_category_chart_payload(
        queries: list[str],
        title: str = "",
        chart_type: str = "hbar",
        unit: str = "none",
        labels: list[str] | None = None,
        top_n: int = 10,
        second_unit: str = "",
    ) -> str:
        """Draw a horizontal bar, bar, pie, donut, gauge or scatter chart of Prometheus values at one moment; it is shown to the user.

        Use it to rank or compare things (top pods by memory, delegations per caller), to show the share of a total, to show a value
        against its limit, or to plot two metrics against each other. A total over a window, such as the last 3 hours, is an instant
        query like increase(x[3h]), not a bucketed time series. The data is fetched and kept by the platform, so you receive only a
        short summary and a chart marker to copy into your reply.

        Args:
            queries: PromQL expressions that return instant vectors, aggregated to the thing to compare, for example sum by (caller) (increase(x[3h])). hbar and bar take 1 to 4 (more than one gives grouped bars); pie and donut exactly 1; gauge 1 (value) or 2 (value, then its limit with the same labels); scatter exactly 2 (x, then y, joined on their labels).
            title: Short chart title.
            chart_type: "hbar" (default, horizontal bars, best for rankings and long names), "bar" (vertical), "pie" or "donut" (shares of a total, at most 8 slices, the rest become "other"), "gauge" (value against its limit; up to 4), "scatter" (one point per object, x against y).
            unit: One of bytes, bytes_per_second, percent, cores, seconds, requests_per_second, count, none. For a scatter this is the unit of the x query.
            labels: Optional legend labels per query; for a scatter the axis names [x, y].
            top_n: Keep the largest N categories (default 10, at most 25).
            second_unit: Scatter only: the unit of the y query when it differs from `unit`.
        """
        try:
            return _generate_category(scope, queries, title, chart_type, unit, labels, top_n, second_unit)
        except ChartError as exc:
            log("chart_rejected", reason=str(exc)[:200])
            return f"ERROR: {exc}"

    return tool(generate_category_chart_payload)
