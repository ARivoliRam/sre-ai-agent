"""A minimal in-cluster Kubernetes API client, standard library only: the collector lists pods, services, ingresses and Trivy reports.

`transport(method, path, headers, body, timeout)` returns (status, body bytes) and is injectable. The default talks to the API server
of the pod's own cluster with the service account token, which is read again on every call because Kubernetes rotates it.
"""
from __future__ import annotations

import json
import os
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable, Iterator

SERVICE_ACCOUNT = "/var/run/secrets/kubernetes.io/serviceaccount"
Transport = Callable[[str, str, dict, "bytes | None", float], "tuple[int, bytes]"]


class KubeError(Exception):
    def __init__(self, message: str, *, status: int = 0) -> None:
        super().__init__(message)
        self.status = status


def in_cluster_transport(method: str, path: str, headers: dict, body: bytes | None, timeout: float) -> tuple[int, bytes]:
    host, port = os.environ.get("KUBERNETES_SERVICE_HOST", ""), os.environ.get("KUBERNETES_SERVICE_PORT", "443")
    if not host:
        raise KubeError("not running in a Kubernetes cluster (KUBERNETES_SERVICE_HOST is not set)")
    try:
        with open(f"{SERVICE_ACCOUNT}/token", encoding="utf-8") as handle:
            token = handle.read().strip()
        context = ssl.create_default_context(cafile=f"{SERVICE_ACCOUNT}/ca.crt")
    except OSError as exc:
        raise KubeError(f"the service account token or CA cannot be read: {type(exc).__name__}") from exc
    url = f"https://{'[' + host + ']' if ':' in host else host}:{port}{path}"
    request = urllib.request.Request(url, data=body, method=method, headers={**headers, "Authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()
    except Exception as exc:
        raise KubeError(f"the Kubernetes API is unreachable: {type(exc).__name__}") from exc


class KubeClient:
    def __init__(self, transport: Transport = in_cluster_transport, *, timeout: float = 60.0) -> None:
        self._transport, self._timeout = transport, timeout

    def get_json(self, path: str) -> dict:
        status, raw = self._transport("GET", path, {"Accept": "application/json"}, None, self._timeout)
        if status >= 400:
            message = ""
            try:
                message = str(json.loads(raw).get("message", ""))
            except (ValueError, AttributeError):
                pass
            raise KubeError(f"the Kubernetes API answered {status} for GET {path.split('?')[0]}: {message[:200]}".rstrip(": "), status=status)
        try:
            return json.loads(raw or b"{}")
        except ValueError as exc:
            raise KubeError("the Kubernetes API answered with something that is not JSON") from exc

    def pages(self, path: str, page: int = 200) -> Iterator[list[dict]]:
        """The items of a list, one page at a time, so a large list is never held in memory at once."""
        token = ""
        while True:
            query = {"limit": page, **({"continue": token} if token else {})}
            body = self.get_json(f"{path}?{urllib.parse.urlencode(query)}")
            yield body.get("items") or []
            token = (body.get("metadata") or {}).get("continue") or ""
            if not token:
                return
