"""What a person needs to review a pull request, as data: the diff hunks, the dependency change and the checks of the commit that was tested.

Nothing here judges a change. Every function is deterministic and bounded, so the numbers and versions a reviewer reads come from Azure DevOps
and the file contents, never from a model.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from difflib import unified_diff
from typing import Callable

from .ado_repos import AdoError
from .prstats import MAX_BYTES, MAX_FILES, MAX_LINES
from .versions import bump_level, parse_constraint, scan_terraform

CONTEXT_LINES = 3
MAX_DIFF_CHARS = 20_000
MAX_FILE_CHARS = 6_000
MAX_DEPENDENCIES = 40
MAX_FLAGS = 12
LOCK_FILES = (".terraform.lock.hcl", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Pipfile.lock", "go.sum", "Cargo.lock")

_CHANGE = re.compile(r"`([^`]+)`\s*(?:->|→|&rarr;)\s*`([^`]+)`")
_LINK = re.compile(r"^\[([^\]]+)\]\(")
_SEPARATOR = re.compile(r"^[\s:|-]*$")


@dataclass
class Changed:
    path: str
    change: str  # add, edit, delete, rename ... as Azure DevOps names it
    old: str | None = None  # None: the text was not read, `note` says why
    new: str | None = None
    note: str = ""
    renamed_from: str = ""


class _Unreadable(Exception):
    pass


def _path(change: dict) -> str:
    return str((change.get("item") or {}).get("path", "")).lstrip("/")


def is_lock(path: str) -> bool:
    return path.rsplit("/", 1)[-1] in LOCK_FILES


def _text(read_blob: Callable[[str], bytes], object_id: str | None) -> str:
    if not object_id:
        return ""
    try:
        raw = read_blob(object_id)
    except AdoError as exc:
        raise _Unreadable("could not be read from the repository") from exc
    if len(raw) > MAX_BYTES:
        raise _Unreadable(f"larger than {MAX_BYTES} bytes")
    if b"\0" in raw[:8000]:
        raise _Unreadable("binary file")
    text = raw.decode("utf-8", "replace")
    if len(text.splitlines()) > MAX_LINES:
        raise _Unreadable(f"more than {MAX_LINES} lines")
    return text


def load_changes(diff: dict, read_blob: Callable[[str], bytes]) -> tuple[list[Changed], bool]:
    """The changed files of an Azure DevOps commit diff with the text of both sides, lock files last; False when the list is not the whole change."""
    entries = [c for c in diff.get("changes") or [] if (c.get("item") or {}).get("gitObjectType") == "blob" and not (c.get("item") or {}).get("isFolder")]
    entries.sort(key=lambda c: (is_lock(_path(c)), _path(c)))
    complete = bool(diff.get("allChangesIncluded", True))
    files: list[Changed] = []
    for number, change in enumerate(entries):
        item, kind = change["item"], str(change.get("changeType", "")).lower()
        entry = Changed(_path(change), kind, renamed_from=str(change.get("originalPath") or change.get("sourceServerItem") or "").lstrip("/"))
        files.append(entry)
        if number >= MAX_FILES:
            entry.note, complete = f"not read: more than {MAX_FILES} files changed", False
            continue
        old_id = None if "add" in kind else item.get("originalObjectId") or (item.get("objectId") if "delete" in kind else None)
        new_id = None if "delete" in kind else item.get("objectId")
        try:
            entry.old, entry.new = _text(read_blob, old_id), _text(read_blob, new_id)
        except _Unreadable as exc:
            entry.note = str(exc)
    return files, complete


# ---------------------------------------------------------------------- the diff
def hunks(old: str, new: str) -> tuple[str, int, int]:
    """Unified diff hunks with `@@ -old,n +new,n @@` line references, and the lines added and removed."""
    lines = list(unified_diff(old.splitlines(), new.splitlines(), n=CONTEXT_LINES, lineterm=""))[2:]  # the first two lines are the file headers
    return "\n".join(lines), sum(1 for line in lines if line.startswith("+")), sum(1 for line in lines if line.startswith("-"))


def render_diff(files: list[Changed], complete: bool, only: str = "") -> dict:
    """The hunks of every changed file within a character budget; `only` selects one file and gets the whole budget."""
    chosen = [f for f in files if not only or f.path == only]
    budget, per_file = MAX_DIFF_CHARS, MAX_DIFF_CHARS if only else MAX_FILE_CHARS
    hint = "" if only else "; call again with path to read this file's diff"
    rows: list[dict] = []
    for f in chosen:
        row: dict = {"path": f.path, "change": f.change}
        if f.renamed_from:
            row["renamed_from"] = f.renamed_from
        if f.old is None or f.new is None:
            rows.append({**row, "diff": None, "note": f.note or "not read"})
            continue
        text, row["added"], row["removed"] = hunks(f.old, f.new)
        room = min(per_file, budget)
        if room <= 0:
            row.update(diff=None, note=f"omitted: the output limit is reached{hint}")
        elif len(text) > room:
            shown = text[:room].rsplit("\n", 1)[0]  # whole lines only
            row.update(diff=shown, truncated=True, note=f"cut after {len(shown)} characters{hint}")
            budget -= len(shown)
        else:
            row["diff"] = text
            budget -= len(text)
        rows.append(row)
    shown_in_full = all(r["diff"] is not None and not r.get("truncated") for r in rows)
    return {"files_total": len(files), "files_shown": sum(1 for r in rows if r["diff"]), "complete": complete and shown_in_full, "files": rows}


# ---------------------------------------------------------------------- the dependency change
_OPERATOR = re.compile(r"^(==|~=|\^|~>|~|>=|<=|!=|>|<|=)?\s*")


def _split_operator(text: str) -> tuple[str, str]:
    text = text.strip()
    found = _OPERATOR.match(text)
    return (found.group(1) or ""), text[found.end():]


def _bump(old: str, new: str) -> str | None:
    """The size of a version step (patch, minor, major); None for a range, a different operator, a digest or a step that is not an increase."""
    (op_old, rest_old), (op_new, rest_new) = _split_operator(old), _split_operator(new)
    was, now = parse_constraint(rest_old), parse_constraint(rest_new)
    if op_old != op_new or was is None or now is None:
        return None
    return bump_level(was.parts, now.parts)


def description_dependencies(description: str) -> list[dict]:
    """The rows of the table Renovate writes into its pull request description (Package, Type, Update, Change)."""
    rows: list[dict] = []
    header: list[str] = []
    for line in description.splitlines():
        if not line.lstrip().startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        lowered = [cell.lower() for cell in cells]
        if "package" in lowered and "change" in lowered:
            header = lowered
            continue
        if not header or _SEPARATOR.match(line):
            continue
        row = dict(zip(header, cells))
        change = _CHANGE.search(row.get("change", ""))
        if not change:
            continue
        package = row.get("package", "")
        link = _LINK.match(package)
        name = (link.group(1) if link else re.split(r"\s+\(", package)[0]).strip("`* ")
        rows.append({"name": name, "type": row.get("type", ""), "update": row.get("update", "").lower(), "from": change.group(1), "to": change.group(2)})
    return rows


def _same(name: str, dep: dict) -> bool:
    """Whether a package name of the description is the pin of the diff: its label, its source, or the name part of its registry address."""
    parts = [p for p in str(dep["source"]).lower().split("/") if p]
    names = {str(dep["name"]).lower(), "/".join(parts)}
    if dep["type"] == "module" and len(parts) >= 3:  # [host/]namespace/name/provider
        names.add(parts[-2])
    elif dep["type"] == "provider" and parts:
        names.add(parts[-1])
    elif dep["type"] == "terraform":
        names.add("hashicorp/terraform")
    wanted = name.lower()
    return wanted in names or any(wanted.endswith("/" + n) for n in names if n)


def dependency_changes(files: list[Changed], complete: bool, description: str) -> dict:
    """Which package moves from which version to which, from the Terraform pins the diff changes and the table Renovate wrote.

    The diff is the evidence; the description only adds what the diff cannot show (other file types) and is marked as such.
    """
    flags: list[str] = []
    found: dict[tuple, dict] = {}
    explained: set[str] = set()
    for f in files:
        if not f.path.endswith(".tf") or f.old is None or f.new is None:
            continue
        before = {(p.kind, p.name, p.source): p for p in scan_terraform(f.path, f.old)}
        after = {(p.kind, p.name, p.source): p for p in scan_terraform(f.path, f.new)}
        for key, pin in after.items():
            was = before.get(key)
            if was is None:
                flags.append(f"{pin.kind} {pin.name} is new in {f.path}")
            elif was.constraint != pin.constraint:
                dep = found.setdefault(
                    (*key, was.constraint, pin.constraint),
                    {"name": pin.name, "type": pin.kind, "source": pin.source, "from": was.constraint, "to": pin.constraint, "bump": _bump(was.constraint, pin.constraint), "evidence": "diff", "files": []},
                )
                dep["files"].append({"file": f.path, "line": pin.line})
                explained.add(f.path)
        flags += [f"{pin.kind} {pin.name} was removed from {f.path}" for key, pin in before.items() if key not in after]
    deps = list(found.values())
    for row in description_dependencies(description):
        match = next((d for d in deps if d["evidence"] == "diff" and _same(row["name"], d)), None)
        if match:
            match["update"] = row["update"]
            continue
        deps.append({"name": row["name"], "type": row["type"], "source": "", "from": row["from"], "to": row["to"], "bump": _bump(row["from"], row["to"]) or row["update"] or None, "evidence": "description", "files": []})
    description_only = [d for d in deps if d["evidence"] == "description"]
    if description_only:
        noun = "dependency is" if len(description_only) == 1 else "dependencies are"
        flags.append(f"{len(description_only)} {noun} known only from Renovate's description (the diff scan reads Terraform pins, not other file types), so which files they touch is not verified")
    unclear = [d for d in deps if d["bump"] is None]
    if len(unclear) == 1:
        flags.append(f"{unclear[0]['name']}: {unclear[0]['from']} -> {unclear[0]['to']} is not a plain version step (a range, an operator change or not an increase)")
    elif unclear:
        listed = ", ".join(f"{d['name']} {d['from']} -> {d['to']}" for d in unclear[:3]) + (" ..." if len(unclear) > 3 else "")
        flags.append(f"{len(unclear)} version steps could not be sized (a range, an operator change, a digest or not an increase): {listed}")
    if len(deps) > 1:
        flags.append(f"grouped update: {len(deps)} dependencies change in this pull request")
    if not deps:
        flags.append("no dependency version change could be derived from the diff or the description")
    if not complete:
        flags.append("the diff is not complete (too many files or too large to read), so dependencies may be missing")
    lock_files = [f.path for f in files if is_lock(f.path)]
    unexplained = [f.path for f in files if f.path not in explained and f.path not in lock_files]
    if deps and unexplained and not description_only:  # with description-only dependencies the files are expected to be unattributed, and the flag above says so
        flags.append(f"files that explain no dependency: {', '.join(unexplained[:5])}")
    if len(deps) > MAX_DEPENDENCIES:
        flags.append(f"only the first {MAX_DEPENDENCIES} of {len(deps)} dependencies are listed")
    return {
        "dependencies": deps[:MAX_DEPENDENCIES],
        "grouped": len(deps) > 1,
        "files_changed": [f.path for f in files],
        "lock_files": lock_files,
        "unexplained_files": unexplained,
        "flags": flags[:MAX_FLAGS],
    }


# ---------------------------------------------------------------------- the checks
def _int(value: object) -> int | None:
    try:
        return int(value)  # type: ignore[call-overload]
    except (TypeError, ValueError):
        return None


def policy_row(evaluation: dict) -> dict:
    """One policy evaluation of a pull request: its name, Azure DevOps' state, whether it blocks, when it ran and the build it started."""
    config = evaluation.get("configuration") or {}
    kind = (config.get("type") or {}).get("displayName", "")
    return {
        "name": (config.get("settings") or {}).get("displayName") or kind,
        "type": kind,
        "state": evaluation.get("status", ""),
        "blocking": bool(config.get("isBlocking")),
        "started": evaluation.get("startedDate", ""),
        "completed": evaluation.get("completedDate", ""),
        "build_id": _int((evaluation.get("context") or {}).get("buildId")),
    }


def build_summary(build: dict, merge_commit: str, source_commit: str, url: str) -> dict:
    """A pipeline run, with the commit it built and whether that is the commit the pull request has now (None: it cannot be told)."""
    tested = str(build.get("sourceVersion") or "")
    current = (tested in (merge_commit, source_commit)) if tested and (merge_commit or source_commit) else None
    return {
        "id": build.get("id"),
        "number": build.get("buildNumber", ""),
        "pipeline": (build.get("definition") or {}).get("name", ""),
        "status": build.get("status", ""),
        "result": build.get("result", ""),
        "queued": build.get("queueTime", ""),
        "started": build.get("startTime", ""),
        "finished": build.get("finishTime", ""),
        "tested_commit": tested,
        "current": current,
        "url": url,
    }


def overall(states: list[str]) -> str:
    """failing, pending, passing or none, from Azure DevOps policy states."""
    relevant = {s for s in states if s != "notApplicable"}
    if not relevant:
        return "none"
    if relevant & {"rejected", "broken"}:
        return "failing"
    return "pending" if relevant & {"queued", "running"} else "passing"
