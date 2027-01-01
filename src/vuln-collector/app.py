"""vuln-collector: reads what runs in the cluster and what Trivy Operator found in it, and reports it to the incident engine.

It decides nothing: scope, severity floors, tickets and budgets are the engine's. It only needs read access to the cluster.
"""
from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from collector.collect import Config, run_pass
from collector.kube import KubeClient

HEARTBEAT = Path(os.environ.get("HEARTBEAT_FILE", "/tmp/vuln-collector-heartbeat"))


def log(event: str, **fields) -> None:
    print(json.dumps({"type": event, **fields}), flush=True)


def _list(name: str, default: str = "") -> tuple[str, ...]:
    return tuple(part.strip() for part in os.environ.get(name, default).split(",") if part.strip())


def config_from_env() -> Config:
    return Config(
        cluster=os.environ["CLUSTER_NAME"],
        engine_url=os.environ["INCIDENT_ENGINE_URL"].rstrip("/"),
        namespaces_include=_list("NAMESPACES_INCLUDE"),
        namespaces_exclude=_list("NAMESPACES_EXCLUDE"),
        register_min_severity=os.environ.get("REGISTER_MIN_SEVERITY", "high"),
        own_registries=_list("OWN_REGISTRIES"),
        addon_namespaces=_list("ADDON_NAMESPACES", "kube-system"),
        interval_seconds=int(os.environ.get("SCAN_INTERVAL_SECONDS", "600")),
    )


class EnginePoster:
    def __init__(self, base_url: str, timeout: float = 60.0) -> None:
        self.base_url, self.timeout = base_url, timeout

    def __call__(self, path: str, body: dict) -> dict:
        request = urllib.request.Request(
            f"{self.base_url}{path}", data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}, method="POST"
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:  # noqa: S310 - the engine URL comes from the chart
                return json.load(response)
        except urllib.error.HTTPError as exc:
            raise RuntimeError(f"the incident engine answered {exc.code} for {path}: {exc.read()[:200].decode('utf-8', 'replace')}") from exc


def beat() -> None:
    HEARTBEAT.touch()


def main() -> None:
    config = config_from_env()
    if not config.namespaces_include:
        log("collector_idle", reason="NAMESPACES_INCLUDE is empty: nothing is in scope")
    kube, post = KubeClient(), EnginePoster(config.engine_url)
    log("collector_started", cluster=config.cluster, include=config.namespaces_include, exclude=config.namespaces_exclude, interval=config.interval_seconds)
    while True:
        beat()
        started = time.monotonic()
        try:
            if config.namespaces_include:
                log("collector_pass", **run_pass(kube, post, config, beat))
        except Exception as exc:  # the next pass tries again; a half-read cluster is never swept
            log("collector_pass_failed", error=f"{type(exc).__name__}: {str(exc)[:300]}")
        beat()
        time.sleep(max(config.interval_seconds - (time.monotonic() - started), 30))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)
