"""The newest released version of a Terraform module, provider or Terraform itself, from the public registry or a private one.

`fetch(url, headers, timeout)` returns parsed JSON and is injectable. A bearer token is only ever sent to the configured private
registry host, never to the public registry or to any other host.
"""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable

PUBLIC_REGISTRY = "registry.terraform.io"
CHECKPOINT = "https://checkpoint-api.hashicorp.com/v1/check/terraform"
_STABLE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]*$")

Fetch = Callable[[str, dict, float], Any]


class RegistryError(Exception):
    pass


@dataclass(frozen=True)
class Latest:
    version: str
    source: str  # where the answer came from
    checked: int  # how many releases were looked at


def urllib_fetch(url: str, headers: dict, timeout: float) -> Any:
    request = urllib.request.Request(url, headers={"Accept": "application/json", **headers})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.load(response)
    except urllib.error.HTTPError as exc:
        raise RegistryError(f"{url.split('?')[0]} answered {exc.code}") from exc
    except Exception as exc:
        raise RegistryError(f"{url.split('?')[0]} failed: {type(exc).__name__}") from exc


def newest_stable(versions: list[str]) -> str | None:
    """The highest x.y.z among the versions; pre-releases (1.2.3-rc1) never count."""
    stable = [(tuple(int(p) for p in m.groups()), v) for v in versions if (m := _STABLE.match(v))]
    return max(stable)[1] if stable else None


class Registry:
    def __init__(self, *, fetch: Fetch = urllib_fetch, private_host: str = "", private_token: str = "", timeout: float = 10.0) -> None:
        self._fetch, self._timeout = fetch, timeout
        self.private_host, self.private_token = private_host.lower(), private_token

    def _get(self, url: str, *, host: str = "") -> Any:
        headers = {"Authorization": f"Bearer {self.private_token}"} if self.private_token and host and host == self.private_host else {}
        return self._fetch(url, headers, self._timeout)

    # ------------------------------------------------------------------ kinds
    def latest(self, kind: str, *, name: str = "", source: str = "") -> Latest:
        if kind == "terraform":
            return self._core()
        if kind == "provider":
            return self._provider(source or name)
        if kind == "module":
            return self._module(source)
        raise RegistryError(f"unknown kind {kind!r}: use module, provider or terraform")

    def _core(self) -> Latest:
        body = self._get(CHECKPOINT)
        version = str(body.get("current_version") or "")
        if not _STABLE.match(version):
            raise RegistryError("the HashiCorp checkpoint gave no release version")
        return Latest(version, "checkpoint-api.hashicorp.com", 1)

    def _provider(self, source: str) -> Latest:
        parts = source.strip("/").split("/")
        if len(parts) == 1:
            parts = ["hashicorp", parts[0]]
        if len(parts) == 3:  # registry.terraform.io/hashicorp/aws
            host, parts = parts[0].lower(), parts[1:]
            if host != PUBLIC_REGISTRY:
                raise RegistryError(f"providers of {host} are not looked up here")
        if len(parts) != 2 or not all(_NAME.match(p) for p in parts):
            raise RegistryError(f"{source!r} is not a provider source (namespace/type)")
        body = self._get(f"https://{PUBLIC_REGISTRY}/v1/providers/{parts[0]}/{parts[1]}/versions")
        versions = [str(v.get("version")) for v in body.get("versions") or []]
        newest = newest_stable(versions)
        if newest is None:
            raise RegistryError(f"no stable release of {parts[0]}/{parts[1]} was found")
        return Latest(newest, PUBLIC_REGISTRY, len(versions))

    def _module(self, source: str) -> Latest:
        parts = source.strip("/").split("/")
        host = PUBLIC_REGISTRY
        if len(parts) == 4:
            host, parts = parts[0].lower(), parts[1:]
        if len(parts) != 3 or not all(_NAME.match(p) for p in parts):
            raise RegistryError(f"{source!r} is not a registry module source (namespace/name/provider)")
        if host == PUBLIC_REGISTRY:
            base = f"https://{PUBLIC_REGISTRY}/v1/modules/"
        else:
            discovery = self._get(f"https://{host}/.well-known/terraform.json", host=host)
            path = str(discovery.get("modules.v1") or "")
            if not path:
                raise RegistryError(f"{host} does not publish a module registry")
            base = path if path.startswith("http") else f"https://{host}{path}"
            base = base if base.endswith("/") else base + "/"
        body = self._get(f"{base}{'/'.join(parts)}/versions", host=host)
        listed = body.get("modules") or []
        versions = [str(v.get("version")) for m in listed for v in m.get("versions") or []]
        newest = newest_stable(versions)
        if newest is None:
            raise RegistryError(f"no stable release of {'/'.join(parts)} was found on {host}")
        return Latest(newest, host, len(versions))
