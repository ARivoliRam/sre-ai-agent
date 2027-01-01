"""The only hands the model has on the checkout: three read tools over files a recipe allows. No shell, no network, no writes.

Changes reach disk only through `write`, called by platform code with a plan that already passed the guard.
"""
from __future__ import annotations

import time
from pathlib import Path
from typing import Callable, Iterable

from .guard import FileChange, matches, path_allowed
from .plan import PlanEdit
from .textio import read_text, write_text

_MAX_READ_LINES = 200
_MAX_LIST = 100
_MAX_HITS = 40
_MAX_FILE_BYTES = 1_000_000


class Sandbox:
    def __init__(
        self,
        root: Path,
        tracked: Iterable[str],
        *,
        allow: Iterable[str],
        deny: Iterable[str],
        max_calls: int,
        deadline_seconds: float,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.root = root
        self.files = sorted(p for p in tracked if path_allowed(p, tuple(allow), tuple(deny)))
        self._allowed = frozenset(self.files)
        self.max_calls, self._clock = max_calls, clock
        self._deadline = clock() + deadline_seconds
        self.calls = 0

    def _over_budget(self) -> str | None:
        self.calls += 1
        if self.calls > self.max_calls:
            return "ERROR: tool budget exhausted. Stop and give your final reply."
        if self._clock() > self._deadline:
            return "ERROR: time budget exhausted. Stop and give your final reply."
        return None

    def _text(self, path: str) -> tuple[str | None, str | None]:
        if path not in self._allowed:
            return None, f"ERROR: {path!r} is not a file you may use. Use list_files or search_files to find paths."
        target = self.root / path
        if target.is_symlink() or not target.is_file() or target.stat().st_size > _MAX_FILE_BYTES:
            return None, f"ERROR: {path!r} cannot be read."
        try:
            return read_text(target), None
        except UnicodeDecodeError:
            return None, f"ERROR: {path!r} is not a text file."

    # ------------------------------------------------------------ model tools
    def list_files(self, directory: str = "") -> str:
        if (blocked := self._over_budget()) is not None:
            return blocked
        prefix = directory.strip().strip("/")
        prefix = f"{prefix}/" if prefix else ""
        children: set[str] = set()
        for path in self.files:
            if path.startswith(prefix):
                head, sep, _ = path[len(prefix):].partition("/")
                children.add(f"{head}/" if sep else head)
        if not children:
            return f"No usable files under {directory!r}."
        shown = sorted(children)[:_MAX_LIST]
        more = f"\n... {len(children) - _MAX_LIST} more" if len(children) > _MAX_LIST else ""
        return "\n".join(shown) + more

    def search_files(self, text: str, path_glob: str = "") -> str:
        if (blocked := self._over_budget()) is not None:
            return blocked
        needle = text.strip().lower()
        if len(needle) < 3:
            return "ERROR: give at least 3 characters to search for."
        hits: list[str] = []
        for path in self.files:
            if path_glob and not matches(path, (path_glob,)):
                continue
            body, _ = self._text(path)
            if body is None:
                continue
            for number, line in enumerate(body.splitlines(), 1):
                if needle in line.lower():
                    hits.append(f"{path}:{number}: {line.strip()[:160]}")
                    if len(hits) >= _MAX_HITS:
                        return "\n".join(hits) + f"\n... stopped at {_MAX_HITS} matches, narrow the search"
        return "\n".join(hits) if hits else f"No matches for {text!r}."

    def read_file(self, path: str, start_line: int = 1, end_line: int = 0) -> str:
        if (blocked := self._over_budget()) is not None:
            return blocked
        body, error = self._text(path)
        if error:
            return error
        lines = body.splitlines()
        start = max(int(start_line), 1)
        end = int(end_line) if end_line and int(end_line) >= start else start + _MAX_READ_LINES - 1
        end = min(end, start + _MAX_READ_LINES - 1, len(lines))
        shown = "\n".join(f"{n}: {lines[n - 1]}" for n in range(start, end + 1))
        tail = f"\n... {len(lines) - end} more lines, call again with start_line={end + 1}" if end < len(lines) else ""
        return shown + tail

    # ---------------------------------------------------------- platform side
    def simulate(self, edits: Iterable[PlanEdit]) -> tuple[list[FileChange], list[str]]:
        """What the files would look like after the edits, and why any edit cannot be applied. Writes nothing."""
        originals: dict[str, str] = {}
        texts: dict[str, str] = {}
        errors: list[str] = []
        for edit in edits:
            if edit.path not in texts:
                body, error = self._text(edit.path)
                if error:
                    errors.append(error)
                    continue
                originals[edit.path], texts[edit.path] = body, body
            found = texts[edit.path].count(edit.old)
            if not edit.old or edit.old == edit.new or found != 1:
                errors.append(f"{edit.path}: the old text must differ from the new text and match exactly one place (matches {found})")
                continue
            texts[edit.path] = texts[edit.path].replace(edit.old, edit.new, 1)
        return [FileChange(p, originals[p], t) for p, t in texts.items() if t != originals[p]], errors

    def write(self, changes: Iterable[FileChange]) -> None:
        for change in changes:
            if change.path not in self._allowed or change.new is None:
                raise ValueError(f"refusing to write {change.path!r}")
            write_text(self.root / change.path, change.new)
