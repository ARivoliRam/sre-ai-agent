"""A minimal in-cluster Kubernetes API client, standard library only: the analyser reads the Renovate CronJob, its Jobs and pod logs.

`transport(method, path, headers, body, timeout)` returns (status, body bytes) and is injectable. The default one talks to the API
server of the pod's own cluster with the service account token, which is read again on every call because Kubernetes rotates it.
"""
from __future__ import annotations

import json
import os
import ssl
import urllib.error
import urllib.request
from typing import Callable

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


def default_namespace() -> str:
    try:
        with open(f"{SERVICE_ACCOUNT}/namespace", encoding="utf-8") as handle:
            return handle.read().strip()
    except OSError:
        return ""


class KubeClient:
    def __init__(self, transport: Transport = in_cluster_transport, *, timeout: float = 10.0) -> None:
        self._transport, self._timeout = transport, timeout

    def _call(self, method: str, path: str, body: dict | None = None, accept: str = "application/json") -> bytes:
        headers = {"Accept": accept, "Content-Type": "application/json"}
        status, raw = self._transport(method, path, headers, json.dumps(body).encode() if body is not None else None, self._timeout)
        if status >= 400:
            message = ""
            try:
                message = str(json.loads(raw).get("message", ""))
            except (ValueError, AttributeError):
                pass
            raise KubeError(f"the Kubernetes API answered {status} for {method} {path.split('?')[0]}: {message[:200]}".rstrip(": "), status=status)
        return raw

    def get_json(self, path: str) -> dict:
        try:
            return json.loads(self._call("GET", path) or b"{}")
        except ValueError as exc:
            raise KubeError("the Kubernetes API answered with something that is not JSON") from exc

    def get_text(self, path: str) -> str:
        # The pod log endpoint answers 406 to `Accept: text/plain`.
        return self._call("GET", path, accept="*/*").decode("utf-8", "replace")

    def post_json(self, path: str, body: dict) -> dict:
        try:
            return json.loads(self._call("POST", path, body) or b"{}")
        except ValueError as exc:
            raise KubeError("the Kubernetes API answered with something that is not JSON") from exc
