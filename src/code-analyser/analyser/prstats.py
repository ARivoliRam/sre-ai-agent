"""Lines added and removed by a pull request, counted from the old and new text of each changed file."""
from __future__ import annotations

from difflib import SequenceMatcher

MAX_FILES = 25
MAX_BYTES = 300_000
MAX_LINES = 5000


def count_lines(old: str, new: str) -> tuple[int, int]:
    """(added, removed) lines between two texts; a replaced line counts once on each side."""
    before, after = old.splitlines(), new.splitlines()
    added = removed = 0
    for tag, i1, i2, j1, j2 in SequenceMatcher(None, before, after, autojunk=False).get_opcodes():
        if tag in ("replace", "delete"):
            removed += i2 - i1
        if tag in ("replace", "insert"):
            added += j2 - j1
    return added, removed


def diff_stats(diff: dict, read_blob) -> dict:
    """{"files": n, "added": n, "removed": n} for an Azure DevOps commit diff; added and removed are None when the change is too big to count.

    `read_blob(object_id)` returns the bytes of a blob. Folders, binary files and files over MAX_BYTES are not counted line by line.
    """
    entries = [c for c in diff.get("changes") or [] if not (c.get("item") or {}).get("isFolder") and (c.get("item") or {}).get("gitObjectType") == "blob"]
    files = len(entries)
    if not diff.get("allChangesIncluded", True) or files > MAX_FILES:
        return {"files": files, "added": None, "removed": None}
    added = removed = 0
    for change in entries:
        item, kind = change["item"], str(change.get("changeType", "")).lower()
        old_id = None if "add" in kind else item.get("originalObjectId") or (item.get("objectId") if "delete" in kind else None)
        new_id = None if "delete" in kind else item.get("objectId")
        texts = []
        for object_id in (old_id, new_id):
            raw = read_blob(object_id) if object_id else b""
            if len(raw) > MAX_BYTES or b"\0" in raw[:8000]:
                return {"files": files, "added": None, "removed": None}
            texts.append(raw.decode("utf-8", "replace"))
        if any(len(text.splitlines()) > MAX_LINES for text in texts):
            return {"files": files, "added": None, "removed": None}
        plus, minus = count_lines(*texts)
        added, removed = added + plus, removed + minus
    return {"files": files, "added": added, "removed": removed}
