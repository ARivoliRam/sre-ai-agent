"""Shrink MCP tool results before they are resent to the model on every later turn.

Each transform either reshapes losslessly (and returns None when the text is not in the exact
format it knows) or, as the last step, truncates with an explicit notice.
"""

from __future__ import annotations

import json
import re

POD_TOOLS = frozenset({"pods_list", "pods_list_in_namespace"})
PROMETHEUS_QUERY_TOOLS = frozenset({"query", "range_query"})

# Columns of the kubectl-style pod table that are long and rarely needed; pods_get has the full object.
_POD_TABLE_DROP = frozenset({"APIVERSION", "KIND", "IP", "NOMINATED NODE", "READINESS GATES", "LABELS"})
_POD_TABLE_REQUIRED = ("NAME", "STATUS", "RESTARTS")

_EVENTS_HEADER = "# The following events"
_EVENT_MESSAGE_CHARS = 300

_SERIES = re.compile(r"^\{(?P<labels>.*)\} => (?P<value>\S+) @\[(?P<ts>[0-9.]+)\]$")
_LABEL = re.compile(r'([A-Za-z_][A-Za-z0-9_]*)="((?:[^"\\]|\\.)*)"')


def shrink_pod_table(text: str) -> str | None:
    """Drop the label/IP/readiness-gate columns of a pod table and the padding between the rest."""
    lines = [line for line in text.splitlines() if line.strip()]
    if len(lines) < 2:
        return None
    cells = [(match.start(), match.group()) for match in re.finditer(r"\S+(?: \S+)*", lines[0])]
    names = [name for _, name in cells]
    if any(required not in names for required in _POD_TABLE_REQUIRED):
        return None
    starts = [start for start, _ in cells] + [None]
    keep = [index for index, name in enumerate(names) if name not in _POD_TABLE_DROP]
    name_index = names.index("NAME")

    def row(line: str) -> list[str]:
        return [line[starts[index]:starts[index + 1]].strip() for index in range(len(names))]

    rows = [row(line) for line in lines]
    if any(not cells_[name_index] or " " in cells_[name_index] for cells_ in rows[1:]):
        return None  # misaligned columns: keep the original rather than guess
    return "\n".join(" | ".join(cells_[index] for index in keep) for cells_ in rows)


def _split_key(line: str) -> tuple[str, str] | None:
    key, separator, value = line.partition(":")
    return (key.strip(), value.strip()) if separator and key.strip() and " " not in key.strip() else None


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] == "'":
        return value[1:-1].replace("''", "'")
    return value


def shrink_events(text: str) -> str | None:
    """Turn the YAML event list into one line per event, merging identical lines."""
    if not text.startswith(_EVENTS_HEADER):
        return None
    items: list[dict[str, list[str]]] = []
    current_key = ""
    for raw in text.splitlines()[1:]:
        if not raw.strip():
            continue
        if raw.startswith("- "):
            parsed = _split_key(raw[2:])
            if parsed is None:
                return None
            items.append({})
            current_key = parsed[0]
            items[-1][current_key] = [parsed[1]] if parsed[1] else []
        elif raw.startswith("  ") and not raw.startswith("   ") and items:
            parsed = _split_key(raw)
            if parsed is None:
                return None
            current_key = parsed[0]
            items[-1][current_key] = [parsed[1]] if parsed[1] else []
        elif raw.startswith("    ") and items and current_key:
            items[-1][current_key].append(raw.strip())
        else:
            return None
    if not items:
        return None

    namespaces = {" ".join(item.get("Namespace", [])) for item in items}
    lines: list[str] = []
    counts: dict[str, int] = {}
    for item in items:
        involved = dict(part for part in map(_split_key, item.get("InvolvedObject", [])) if part)
        message = _unquote(" ".join(item.get("Message", [])))[:_EVENT_MESSAGE_CHARS]
        stamp = re.sub(r"\.\d+", "", " ".join(item.get("Timestamp", []))).replace(" +0000 UTC", "Z")
        target = f"{involved.get('Kind', '?')}/{involved.get('Name', '?')}"
        if len(namespaces) > 1:
            target = f"{' '.join(item.get('Namespace', [])) or '?'}/{target}"
        line = f"{stamp} {' '.join(item.get('Type', ['?']))} {' '.join(item.get('Reason', ['?']))} {target}: {message}"
        if line not in counts:
            lines.append(line)
        counts[line] = counts.get(line, 0) + 1
    body = [f"{line} (x{counts[line]})" if counts[line] > 1 else line for line in lines]
    return f"events ({len(items)}; time type reason object: message):\n" + "\n".join(body)


def shrink_prometheus_result(text: str) -> str | None:
    """Move labels (and the timestamp) that every series shares into one header line."""
    try:
        payload = json.loads(text)
    except ValueError:
        return None
    if not isinstance(payload, dict) or not isinstance(payload.get("result"), str):
        return None
    lines = [line for line in payload["result"].split("\n") if line.strip()]
    if len(lines) < 3:
        return None
    series: list[tuple[dict[str, str], str, str]] = []
    for line in lines:
        match = _SERIES.match(line)
        if match is None:
            return None
        pairs = _LABEL.findall(match["labels"])
        if ", ".join(f'{key}="{value}"' for key, value in pairs) != match["labels"]:
            return None
        series.append((dict(pairs), match["value"], match["ts"]))
    common = {key: value for key, value in series[0][0].items() if all(item[0].get(key) == value for item in series[1:])}
    same_time = len({item[2] for item in series}) == 1
    out = [
        f"{len(series)} series | common labels: "
        + (", ".join(f'{key}="{value}"' for key, value in common.items()) or "none")
        + (f" | evaluated at @[{series[0][2]}]" if same_time else "")
    ]
    for labels, value, stamp in series:
        rest = ", ".join(f'{key}="{val}"' for key, val in labels.items() if key not in common)
        out.append(f"{{{rest}}} => {value}" + ("" if same_time else f" @[{stamp}]"))
    if payload.get("warnings"):
        out.append(f"warnings: {payload['warnings']}")
    return "\n".join(out)


def cap_text(text: str, limit: int) -> str:
    if limit <= 0 or len(text) <= limit:
        return text
    head = text[:limit]
    newline = head.rfind("\n")
    if newline > limit * 0.8:
        head = head[:newline]
    return (
        f"{head}\n[truncated: showed {len(head)} of {len(text)} characters - narrow the query "
        "(namespace, label matchers, fieldSelector, limit) instead of fetching everything]"
    )


def compact_text(tool_name: str, text: str, limit: int) -> str:
    shrunk = None
    if tool_name in POD_TOOLS:
        shrunk = shrink_pod_table(text)
    elif tool_name == "events_list":
        shrunk = shrink_events(text)
    elif tool_name in PROMETHEUS_QUERY_TOOLS:
        shrunk = shrink_prometheus_result(text)
    return cap_text(text if shrunk is None else shrunk, limit)
