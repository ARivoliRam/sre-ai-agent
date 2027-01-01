"""Read-side client of the incident engine's vulnerability register, for the Ask AI page and the agent's tools."""
from __future__ import annotations

import re
import time
import urllib.error
import urllib.parse
from typing import Any, Callable

from .incidents import _http_get, _http_post

CVE_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{2,63}$")
# An application is an image repository (registry/path), a task one remediation action of it (os:base, pkg:<package>, image:update).
APP_KEY_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,299}$")
TASK_KEY_PATTERN = re.compile(r"^[a-z]{2,10}:[A-Za-z0-9][A-Za-z0-9._+:@/-]{0,200}$")


class VulnerabilityDirectory:
    def __init__(
        self,
        base_url: str,
        *,
        editors: list[str] | None = None,
        timeout: float = 5.0,
        fetch: Callable[[str, float], Any] = _http_get,
        post: Callable[[str, dict[str, Any], float], Any] = _http_post,
        clock: Callable[[], float] = time.monotonic,
        availability_ttl: float = 30.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.editors = {e.strip().lower() for e in editors or [] if e.strip()}
        self.timeout = timeout
        self._fetch = fetch
        self._post = post
        self._clock = clock
        self._ttl = availability_ttl
        self._state: tuple[float, bool, bool] | None = None

    def summary(self) -> dict[str, Any]:
        return self._fetch(f"{self.base_url}/v1/vulnerabilities/summary", self.timeout)

    def listing(self, **filters: Any) -> dict[str, Any]:
        query = urllib.parse.urlencode({k: v for k, v in filters.items() if v is not None and v != ""})
        return self._fetch(f"{self.base_url}/v1/vulnerabilities?{query}", self.timeout)

    def images(self) -> list[dict[str, Any]]:
        return self._fetch(f"{self.base_url}/v1/vulnerabilities/images", self.timeout)

    def apps(self, **filters: Any) -> dict[str, Any]:
        query = urllib.parse.urlencode({k: v for k, v in filters.items() if v is not None and v != ""})
        return self._fetch(f"{self.base_url}/v1/vulnerabilities/apps?{query}", self.timeout)

    def app_detail(self, key: str) -> dict[str, Any] | None:
        try:
            return self._fetch(f"{self.base_url}/v1/vulnerabilities/apps/detail?{urllib.parse.urlencode({'key': key})}", self.timeout)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            raise

    def fix_requests(self, **filters: Any) -> dict[str, Any]:
        query = urllib.parse.urlencode({k: v for k, v in filters.items() if v is not None and v != ""})
        return self._fetch(f"{self.base_url}/v1/vulnerabilities/fix-requests?{query}", self.timeout)

    def detail(self, cve_id: str) -> dict[str, Any] | None:
        try:
            return self._fetch(f"{self.base_url}/v1/vulnerabilities/{urllib.parse.quote(cve_id, safe='')}", self.timeout)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            raise

    def request_fix(self, app: str, task: str, *, image: str, requested_by: str, instruction: str) -> dict[str, Any]:
        """Ask the engine for the pull request that carries out one task of an application; the engine applies its limits and the code
        analyser its runbooks."""
        body = {"app": app, "task": task, "image": image, "requested_by": requested_by, "instruction": instruction}
        return self._post(f"{self.base_url}/v1/vulnerabilities/fix-requests", body, 30.0)

    def can_act(self, identity: str) -> bool:
        """Anonymous callers (no SSO, in-cluster calls) never ask for a fix; an empty editors list means every signed-in person may."""
        if not identity or identity == "anonymous":
            return False
        return not self.editors or identity.lower() in self.editors

    def _refresh(self) -> tuple[float, bool, bool]:
        now = self._clock()
        if self._state is None or now - self._state[0] > self._ttl:
            try:
                summary = self.summary()
                self._state = (now, bool(summary.get("enabled")), bool((summary.get("fixes") or {}).get("enabled")))
            except Exception:
                self._state = (now, False, False)
        return self._state

    def available(self) -> bool:
        """True when the engine has vulnerability management on. Cached briefly: the page asks on every load."""
        return self._refresh()[1]

    def fixes_enabled(self) -> bool:
        return self._refresh()[2]
