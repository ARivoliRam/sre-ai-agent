"""Lines changed and comments of the pull requests the page lists, read from the code analyser and remembered for a while."""
from __future__ import annotations

import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Callable

LOG = logging.getLogger("incident_engine")


class PullRequestStats:
    """Fills `changes` and `comments` into pull request rows.

    The numbers come from Azure DevOps through the analyser, several calls per pull request, so a row is looked up at most once per
    `open_ttl` (an open pull request gains comments and pushes) or `closed_ttl` (a finished one hardly changes), and at most `budget` new
    lookups happen per call: the rest of a long list is filled by the next polls. A failed lookup is not repeated for `failure_ttl`;
    the last known numbers stay on the row meanwhile.
    """

    def __init__(
        self,
        fetch: Callable[[int, str], dict],
        *,
        open_ttl: float = 60.0,
        closed_ttl: float = 900.0,
        failure_ttl: float = 60.0,
        budget: int = 12,
        workers: int = 4,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._fetch, self._clock = fetch, clock
        self.open_ttl, self.closed_ttl, self.failure_ttl, self.budget, self.workers = open_ttl, closed_ttl, failure_ttl, budget, workers
        self._seen: dict[tuple[str, int], tuple[float, dict | None]] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _apply(row: dict, found: dict | None) -> None:
        if found is not None:
            row["changes"], row["comments"] = found.get("changes"), found.get("comments")

    def fill(self, rows: list[dict]) -> None:
        now = self._clock()
        due: list[tuple[tuple[str, int], dict]] = []
        with self._lock:
            for row in rows:
                if not row.get("repository") or row.get("pr_id") is None:
                    continue
                key = (str(row["repository"]), int(row["pr_id"]))
                at, found = self._seen.get(key, (None, None))
                self._apply(row, found)
                fresh = self.failure_ttl if found is None else self.open_ttl if row.get("status") == "pr_open" else self.closed_ttl
                if at is None or now - at >= fresh:
                    due.append((key, row))
        due = due[: self.budget]
        if not due:
            return
        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            answers = list(pool.map(lambda item: self._look(*item[0]), due))
        with self._lock:
            for (key, row), found in zip(due, answers):
                if found is None and key in self._seen:
                    found = self._seen[key][1]  # keep what was known; the failure only delays the next try
                self._seen[key] = (now, found)
                self._apply(row, found)

    def _look(self, repository: str, pr_id: int) -> dict | None:
        try:
            found = self._fetch(pr_id, repository)
        except Exception as exc:
            LOG.warning("pull_request_stats_unavailable repository=%s pr=%s error=%s", repository, pr_id, type(exc).__name__)
            return None
        return found if isinstance(found, dict) and "comments" in found else None
