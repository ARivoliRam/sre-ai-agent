"""Background loops: timer evaluation (every replica may run it; SKIP LOCKED keeps them from colliding), the SQS
consumer, and, in active mode only, the outbox delivery workers and the ADO reconciler."""
from __future__ import annotations

import logging
import threading
import time
from datetime import timedelta
from typing import Callable

from .core import Engine

LOG = logging.getLogger("incident_engine")
_PURGE_EVERY_SECONDS = 3600
_IDLE_POLL_SECONDS = 5


class Runtime:
    def __init__(
        self,
        engine: Engine,
        bus,
        *,
        batch: int,
        retention_days: int,
        wait_seconds: int,
        worker=None,
        reconcile: Callable[[], dict] | None = None,
        reconcile_interval: int = 600,
        code_reconcile: Callable[[], dict] | None = None,
        code_reconcile_interval: int = 20,
        vulnerability=None,
    ) -> None:
        self.engine = engine
        self.bus = bus
        self.batch = batch
        self.retention_days = retention_days
        self.wait_seconds = wait_seconds
        self.worker = worker
        self.reconcile = reconcile
        self.reconcile_interval = reconcile_interval
        self.code_reconcile = code_reconcile
        self.code_reconcile_interval = code_reconcile_interval
        self.vulnerability = vulnerability
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []

    def start(self) -> None:
        self._spawn(self._timer_loop, "timers")
        if self.vulnerability is not None and self.vulnerability.config.enabled:
            self._spawn(self._vulnerability_loop, "vulnerability")
        if getattr(self.bus, "queued", False):
            self._spawn(self._consumer_loop, "consumer")
        if self.engine.mode == "active":
            if self.worker is not None:
                self._spawn(lambda: self._worker_loop("ado"), "outbox-ado")
                self._spawn(lambda: self._worker_loop("ai"), "outbox-ai")
                self._spawn(lambda: self._worker_loop("code"), "outbox-code")
            if self.reconcile is not None:
                self._spawn(self._reconcile_loop, "reconciler")
            if self.code_reconcile is not None:
                self._spawn(self._code_reconcile_loop, "code-reconciler")

    def stop(self) -> None:
        self._stop.set()
        for thread in self._threads:
            thread.join(timeout=15)

    def _spawn(self, target, name: str) -> None:
        thread = threading.Thread(target=target, name=name, daemon=True)
        thread.start()
        self._threads.append(thread)

    def _timer_loop(self) -> None:
        last_purge = 0.0
        while not self._stop.is_set():
            try:
                self.engine.evaluate_groups()
            except Exception:
                LOG.exception("group_pass_failed")
            try:
                self.engine.evaluate_due(self.batch)
                if time.monotonic() - last_purge > _PURGE_EVERY_SECONDS:
                    cutoff = self.engine.clock() - timedelta(days=self.retention_days)
                    LOG.info("signals_purged count=%s", self.engine.store.purge_old_signals(cutoff))
                    last_purge = time.monotonic()
            except Exception:
                LOG.exception("timer_pass_failed")
            interval = self.engine.policy.resolve("", "").evaluation_interval_seconds
            self._stop.wait(interval)

    def _vulnerability_loop(self) -> None:
        while not self._stop.is_set():
            try:
                report = self.vulnerability.dispatch()
                if report.get("opened") or report.get("reopened") or report.get("recovered") or report.get("scope_comments"):
                    LOG.info("vulnerabilities_dispatched %s", report)
            except Exception:
                LOG.exception("vulnerability_dispatch_failed")
            self._stop.wait(self.vulnerability.config.dispatch_interval_seconds)

    def _consumer_loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.bus.poll_once(self.engine.ingest, wait_seconds=self.wait_seconds)
            except Exception:
                LOG.exception("consumer_poll_failed")
                self._stop.wait(5)

    def _worker_loop(self, group: str) -> None:
        while not self._stop.is_set():
            try:
                delivered = self.worker.run_once(group)
            except Exception:
                LOG.exception("outbox_pass_failed group=%s", group)
                delivered = 0
            if not delivered:
                self._stop.wait(_IDLE_POLL_SECONDS)

    def _reconcile_loop(self) -> None:
        while not self._stop.is_set():
            try:
                LOG.info("ado_reconciled %s", self.reconcile())
            except Exception:
                LOG.exception("ado_reconcile_failed")
            self._stop.wait(self.reconcile_interval)

    def _code_reconcile_loop(self) -> None:
        while not self._stop.is_set():
            try:
                report = self.code_reconcile()
                if report.get("code_changes_updated"):  # every pass would be a log line every few seconds
                    LOG.info("code_changes_reconciled %s", report)
            except Exception:
                LOG.exception("code_change_reconcile_failed")
            self._stop.wait(self.code_reconcile_interval)
