"""Vulnerability register and the ticket dispatcher.

The collector reports one scanned image at a time; the register is the truth about what runs. A deterministic dispatcher turns every
application (an image repository) that has a Critical CVE into one incident and so one Product Backlog Item, with a child Task for each
remediation action, inside the operator's limits; the model only explains, it never decides what is opened, closed or skipped.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import secrets
import threading
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .ado import DeliveryError
from .core import VULN_FAMILY
from .events import Event, as_utc
from .redact import clean_summary
from .vuln_config import IMAGE_CLASSES, RANK, SEVERITIES, VulnConfig

LOG = logging.getLogger("incident_engine")

SOURCE = "trivy"
_CVE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{2,63}$")
CVE_ID = _CVE
_OPEN = ("OBSERVED", "CANDIDATE", "ACTIVE", "MITIGATING", "VERIFYING")
_LIVE = ("OBSERVED", "CANDIDATE", "ACTIVE", "MITIGATING")  # these hold an active source that a scan pass keeps fresh
MAX_WORKLOADS_PER_IMAGE = 50
MAX_IMAGES_LISTED = 10
MAX_WORKLOADS_LISTED = 5
MAX_FIXES_LISTED = 5
MAX_APP_CVES = 200  # CVEs of one application that a view or a ticket lists
MAX_TASK_CVES_LISTED = 25
_FIX_IN_FLIGHT = ("proposing", "requested", "pr_open")  # a proposal or a pull request is being made, or the pull request waits for a person
_FIX_SPENT = ("proposing", "requested", "pr_open", "merged", "abandoned")  # these used part of the daily budget
_TASK_DONE = "done"
_STATE_ORDER = ("ticketed", "ticketing", "reopening", "pending", "dry_run", "deferred_budget", "out_of_scope", "below_threshold", "disabled")
_ECOSYSTEM = re.compile(r"^[a-z0-9.+-]{1,20}$")
_GO_BUNDLED = "a Go program bundled in the image (the Go runtime and modules are compiled into it; the register does not name it)"


def _text(value: object, limit: int) -> str:
    return clean_summary(str(value or ""))[:limit]


def _time(value: object) -> datetime | None:
    if not value:
        return None
    text = re.sub(r"(\.\d{6})\d+", r"\1", str(value)).replace("Z", "+00:00")
    try:
        return as_utc(datetime.fromisoformat(text))
    except ValueError:
        return None


def _event_severity(severity: str) -> str:
    return "critical" if severity == "critical" else "warning" if severity == "high" else "info"


def repo_of(ref: str) -> str:
    """The application an image belongs to: its repository, whatever tag or digest it runs with."""
    text = str(ref or "")
    if text.startswith("sha256:"):
        return text
    return re.sub(r":[^/:@]+$", "", re.sub(r"@sha256:[0-9a-f]+$", "", text))


def tag_of(ref: str) -> str:
    text = str(ref or "")
    match = None if text.startswith("sha256:") else re.search(r":([^/:@]+)(?:@sha256:[0-9a-f]+)?$", text)
    return match.group(1) if match else ""


def label_of(key: str) -> str:
    if key.startswith("sha256:"):
        return key[:19]
    parts = key.split("/")
    if len(parts) > 1 and re.search(r"[.:]", parts[0]):
        parts = parts[1:]
    return "/".join(parts[-2:])


def _vkey(version: str) -> tuple:
    return tuple((0, int(p)) if p.isdigit() else (1, p) for p in re.split(r"[^0-9A-Za-z]+", version) if p)


def _highest(fixed: set[str]) -> str:
    """Trivy may list several fixed versions in one field ("1.2.3, 1.3.1"); the highest one clears the finding on every branch."""
    versions = {v.strip() for f in fixed for v in f.split(",") if v.strip()}
    return max(versions, key=_vkey) if versions else ""


def _fix_view(row: dict) -> dict:
    return {
        "id": row["id"], "app": row["app_key"], "task": row["task_key"], "image": row["image_ref"], "namespace": row["namespace"],
        "workload": row["workload"], "status": row["status"], "detail": row["detail"], "proposal": row.get("proposal") or "", "repository": row["repository"], "branch": row["branch"],
        "evidence": row.get("evidence") or "", "round": int(row.get("fix_round") or 1),
        "pr_id": row["pr_id"], "pr_url": row["pr_url"], "recipe": row["recipe"], "incident_id": row["incident_id"], "ado_id": row["ado_id"],
        "requested_by": row["requested_by"], "requested_at": as_utc(row["requested_at"]).isoformat(), "updated_at": as_utc(row["updated_at"]).isoformat(),
    }


def _priority(agg: dict) -> tuple:
    """Most exposed first, then the most Critical CVEs, then the most that can be fixed, then the highest score, then the oldest finding."""
    critical = sum(1 for c in agg["cves"].values() if c["severity"] == "critical")
    fixable = sum(1 for c in agg["cves"].values() if c["fixed_versions"])
    top = max((c["cvss"] or 0.0 for c in agg["cves"].values()), default=0.0)
    return (-int(agg["exposed"]), -critical, -fixable, -top, agg["first_seen"], agg["key"])


def _digest(app: dict) -> str:
    raw = json.dumps(
        [
            sorted((c["cve_id"], c["severity"]) for c in app["cves"].values()),
            sorted(t["key"] for t in app["tasks"]),
            sorted(w["namespace"] + "/" + w["name"] for w in app["workloads"].values()),
        ]
    )
    return hashlib.sha256(raw.encode()).hexdigest()[:12]


def _task_digest(task: dict) -> str:
    return hashlib.sha256(json.dumps([sorted(task["cves"]), sorted(task["packages"].items())]).encode()).hexdigest()[:12]


def _key_hash(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()[:8]


def _tasks(app: dict) -> list[dict]:
    """The remediation actions that clear an application's CVEs. A finding without a fixed version has no action yet.

    Own images: every operating-system package is cleared by one rebuild on a patched base image, each library by upgrading it.
    Any other image comes from somebody else, so the one action is to update it."""
    label, own = app["label"], app["class"] == "own"
    by_key: dict[str, dict] = {}
    for f in app["findings"]:
        if not f["fixed"]:
            continue
        key = ("os:base" if f["package_class"] == "os" else f"pkg:{f['package']}") if own else "image:update"
        task = by_key.setdefault(key, {"key": key, "cves": {}, "packages": {}, "images": set(), "fixed": defaultdict(set), "ecosystems": set()})
        task["ecosystems"].add(f.get("ecosystem") or "")
        task["cves"][f["cve_id"]] = max(task["cves"].get(f["cve_id"], "unknown"), f["severity"], key=lambda s: RANK[s])
        task["fixed"][f["package"]].add(f["fixed"])
        task["images"].add(f["image_key"])
    out = []
    for key, t in by_key.items():
        packages = {p: _highest(v) for p, v in t["fixed"].items()}
        cves = sorted(t["cves"], key=lambda c: (-RANK[t["cves"][c]], c))
        known = t["ecosystems"] - {""}
        ecosystem, provenance = (next(iter(known)) if len(known) == 1 else ""), ""
        if key == "os:base":
            kind, title = "os", f"Upgrade the base image of {label} (OS packages)"
        elif key.startswith("pkg:"):
            kind, package = "package", key[4:]
            title = f"Upgrade {package} to {packages[package]}"
            if ecosystem == "golang":  # compiled into a program that something adds to the image: it is not a package that requirements install
                provenance = _GO_BUNDLED
                title = (f"Upgrade the Go runtime (stdlib) bundled in {label} to {packages[package]}" if package == "stdlib"
                         else f"Upgrade Go module {package} bundled in {label} to {packages[package]}")
        else:
            kind, title = "image", f"Update {label} to a release that fixes these CVEs"
        out.append(
            {
                "key": key, "kind": kind, "title": title[:200], "cves": cves, "severity": max(t["cves"].values(), key=lambda s: RANK[s]),
                "cve_severity": dict(t["cves"]), "packages": packages, "images": sorted(t["images"]), "ecosystem": ecosystem, "provenance": provenance,
            }
        )
    out.sort(key=lambda t: (-RANK[t["severity"]], -len(t["cves"]), t["key"]))
    for t in out:
        t["digest"] = _task_digest(t)
    return out


@dataclass
class _Plan:
    state: dict[str, str] = field(default_factory=dict)
    open_now: list[str] = field(default_factory=list)
    reopen: list[str] = field(default_factory=list)
    budget: dict = field(default_factory=dict)
    fixes: dict[str, list] = field(default_factory=dict)
    tasks: dict[str, dict[str, dict]] = field(default_factory=dict)


class VulnerabilityService:
    def __init__(self, engine, config: VulnConfig, *, cluster: str, environment: str = "") -> None:
        self.engine, self.store, self.config = engine, engine.store, config
        self.cluster, self.environment = cluster, environment
        self.proposals = False  # set by the app when strands-agent is configured: a fix request then asks the CVE Remediation Agent for a proposal first
        self._pass = threading.Lock()

    def clock(self) -> datetime:
        return self.engine.clock()

    # ------------------------------------------------------------------ intake
    def ingest_image(self, body: dict) -> dict:
        """Replace everything known about one scanned image. Out-of-scope namespaces and classes never enter the register."""
        cfg = self.config
        if not cfg.enabled:
            return {"status": "disabled"}
        image = body.get("image")
        if not isinstance(image, dict):
            raise ValueError("image must be an object")
        reported = body.get("findings") or []
        if not isinstance(reported, list) or not all(isinstance(f, dict) for f in reported):
            raise ValueError("findings must be a list of objects")
        ref = _text(image.get("ref"), 300)
        if not ref:
            raise ValueError("image.ref is required")
        key = _text(image.get("digest"), 200) or ref
        klass = image.get("class") if image.get("class") in IMAGE_CLASSES else "unknown"
        workloads = []
        for w in image.get("workloads") or []:
            if not isinstance(w, dict):
                raise ValueError("image.workloads must be a list of objects")
            ns, name = _text(w.get("namespace"), 63), _text(w.get("name"), 253)
            if ns and name and cfg.in_scope(ns):
                workloads.append({"namespace": ns, "kind": _text(w.get("kind"), 40), "name": name, "exposed": bool(w.get("exposed"))})
        workloads = sorted(workloads, key=lambda w: (w["namespace"], w["name"]))[:MAX_WORKLOADS_PER_IMAGE]
        if not workloads or klass not in cfg.image_classes:
            return {"status": "out_of_scope", "removed": self.store.vuln_delete_image(self.cluster, key)}

        floor, rows, seen, below = RANK[cfg.register_min_severity], [], set(), 0
        for f in reported:
            cve = str(f.get("id") or "").strip()
            severity = str(f.get("severity") or "").lower()
            severity = severity if severity in SEVERITIES else "unknown"
            if not _CVE.match(cve):
                continue
            if RANK[severity] < floor:
                below += 1
                continue
            package, installed = _text(f.get("package"), 120), _text(f.get("installed"), 80)
            if (cve, package, installed) in seen:
                continue
            seen.add((cve, package, installed))
            try:
                cvss = float(f["cvss"]) if f.get("cvss") is not None else None
            except (TypeError, ValueError):
                cvss = None
            url = str(f.get("url") or "")
            rows.append(
                {
                    "cve_id": cve, "package": package, "installed": installed, "fixed": _text(f.get("fixed"), 80),
                    "severity": severity, "cvss": cvss if cvss is not None and 0 <= cvss <= 10 else None,
                    "title": _text(f.get("title"), 200), "url": url[:300] if url.startswith("https://") else "",
                    "package_class": f.get("package_class") if f.get("package_class") in ("os", "library") else "",
                    "ecosystem": str(f.get("ecosystem") or "").lower() if _ECOSYSTEM.match(str(f.get("ecosystem") or "").lower()) else "",
                }
            )
        reported = image.get("counts") if isinstance(image.get("counts"), dict) else {}
        counts = {s: int(n) for s, n in reported.items() if s in SEVERITIES and isinstance(n, int) and not isinstance(n, bool) and n >= 0}
        stored = self.store.vuln_replace_image(
            self.cluster,
            {"key": key, "ref": ref, "class": klass, "workloads": workloads, "counts": counts, "scanned_at": _time(image.get("scanned_at"))},
            rows,
            self.clock(),
        )
        return {"status": "stored", "below_register_severity": below, **stored}

    def sweep(self, body: dict) -> dict:
        """End of a collector pass: forget images that no longer run, record when the register was last complete, then dispatch."""
        now = self.clock()
        removed = 0
        running = body.get("running")
        complete = bool(body.get("complete")) and isinstance(running, list) and any(running)
        if complete:
            removed = self.store.vuln_keep_images(self.cluster, {str(k) for k in running if k})
        meta = {
            "swept_at": now.isoformat(),
            "complete": complete,
            "images_running": int(body.get("images_running") or 0),
            "images_scanned": int(body.get("images_scanned") or 0),
        }
        with self.store.transaction() as tx:
            tx.set_meta(f"vuln-sweep:{self.cluster}", json.dumps(meta))
        return {"removed_images": removed, "complete": complete, "dispatch": self.dispatch()}

    def freshness(self) -> dict:
        now = self.clock()
        with self.store.transaction() as tx:
            raw = tx.get_meta(f"vuln-sweep:{self.cluster}")
        meta = json.loads(raw) if raw else {}
        swept = _time(meta.get("swept_at"))
        age = int((now - swept).total_seconds()) if swept else None
        running, scanned = meta.get("images_running") or 0, meta.get("images_scanned") or 0
        return {
            "swept_at": swept.isoformat() if swept else None,
            "age_seconds": age,
            "stale": age is None or age > self.config.stale_after_seconds,
            "complete": bool(meta.get("complete")),
            "images_running": running,
            "images_scanned": scanned,
            "coverage": round(scanned / running, 3) if running else None,
        }

    # --------------------------------------------------------------- register
    def _aggregate(self) -> dict[str, dict]:
        """The register by CVE: which images and workloads each one affects."""
        aggs: dict[str, dict] = {}
        for r in self.store.vuln_rows(self.cluster):
            a = aggs.setdefault(
                r["cve_id"],
                {"cve_id": r["cve_id"], "severity": "unknown", "cvss": None, "title": "", "url": "", "fixed_versions": set(), "packages": set(),
                 "images": {}, "first_seen": r["first_seen"], "last_seen": r["last_seen"]},
            )
            if RANK[r["severity"]] > RANK[a["severity"]]:
                a["severity"] = r["severity"]
            if (r["cvss"] or 0) >= (a["cvss"] or 0) and (r["title"] or not a["title"]):
                a["cvss"], a["title"], a["url"] = r["cvss"], r["title"] or a["title"], r["url"] or a["url"]
            if r["fixed_version"]:
                a["fixed_versions"].add(r["fixed_version"])
            a["packages"].add(r["package"])
            a["first_seen"], a["last_seen"] = min(a["first_seen"], r["first_seen"]), max(a["last_seen"], r["last_seen"])
            image = a["images"].setdefault(
                r["image_key"], {"ref": r["image_ref"], "class": r["image_class"], "workloads": r["workloads"], "packages": set(), "fixed_versions": set()}
            )
            image["packages"].add(r["package"])
            if r["fixed_version"]:
                image["fixed_versions"].add(r["fixed_version"])
        for a in aggs.values():
            a["fixable"] = bool(a["fixed_versions"])
            workloads = {(w["namespace"], w["name"]): w for img in a["images"].values() for w in img["workloads"]}
            a["workload_count"] = len(workloads)
            a["namespaces"] = sorted({ns for ns, _ in workloads})
            a["exposed"] = any(w.get("exposed") for w in workloads.values())
        return aggs

    def _apps(self) -> dict[str, dict]:
        """The register by application: an image repository, with every CVE of every tag it runs and the tasks that clear them."""
        apps: dict[str, dict] = {}
        for r in self.store.vuln_rows(self.cluster):
            key = repo_of(r["image_ref"])
            a = apps.setdefault(
                key,
                {"key": key, "label": label_of(key), "class": r["image_class"], "images": {}, "findings": [], "cves": {}, "first_seen": r["first_seen"],
                 "last_seen": r["last_seen"]},
            )
            a["images"].setdefault(r["image_key"], {"key": r["image_key"], "ref": r["image_ref"], "class": r["image_class"], "workloads": r["workloads"]})
            a["findings"].append(
                {
                    "cve_id": r["cve_id"], "severity": r["severity"], "package": r["package"], "installed": r["installed_version"], "fixed": r["fixed_version"],
                    "package_class": r.get("package_class") or "", "ecosystem": r.get("ecosystem") or "", "image_key": r["image_key"], "image_ref": r["image_ref"],
                }
            )
            c = a["cves"].setdefault(
                r["cve_id"],
                {"cve_id": r["cve_id"], "severity": "unknown", "cvss": None, "title": "", "url": "", "packages": set(), "fixed_versions": set(),
                 "first_seen": r["first_seen"]},
            )
            if RANK[r["severity"]] > RANK[c["severity"]]:
                c["severity"] = r["severity"]
            if (r["cvss"] or 0) >= (c["cvss"] or 0) and (r["title"] or not c["title"]):
                c["cvss"], c["title"], c["url"] = r["cvss"], r["title"] or c["title"], r["url"] or c["url"]
            c["packages"].add(r["package"])
            if r["fixed_version"]:
                c["fixed_versions"].add(r["fixed_version"])
            a["first_seen"], a["last_seen"] = min(a["first_seen"], r["first_seen"]), max(a["last_seen"], r["last_seen"])
        for a in apps.values():
            a["class"] = "own" if all(i["class"] == "own" for i in a["images"].values()) else next(i["class"] for i in a["images"].values() if i["class"] != "own")
            a["workloads"] = {(w["namespace"], w["name"]): w for img in a["images"].values() for w in img["workloads"]}
            a["namespaces"] = sorted({ns for ns, _ in a["workloads"]})
            a["exposed"] = any(w.get("exposed") for w in a["workloads"].values())
            a["severity"] = max((c["severity"] for c in a["cves"].values()), key=lambda s: RANK[s])
            a["owner"] = self.config.tickets.owner_of([*a["namespaces"], a["key"], a["label"]])
            a["tasks"] = _tasks(a)
        return apps

    def _fingerprint(self, app: dict) -> str:
        return self._event(app, self.clock()).fingerprint()

    def _latest_incidents(self, apps: dict[str, dict]) -> tuple[dict[str, object], list, list]:
        """The newest incident of each application, every application incident (they count against the daily budget), and the
        per-CVE incidents of the earlier design, which are none of the dispatcher's business any more."""
        by_fingerprint = {self._fingerprint(a): k for k, a in apps.items()}
        latest: dict[str, object] = {}
        mine: list = []
        legacy: list = []
        for inc in (i for i in self.store.family_incidents(VULN_FAMILY) if i.cluster == self.cluster):
            key = (inc.findings or {}).get("vulnerability_app") or by_fingerprint.get(inc.fingerprint)
            if key is None:
                legacy.append(inc)
                continue
            mine.append(inc)
            if key not in latest or inc.episode > latest[key].episode:
                latest[key] = inc
        return latest, mine, legacy

    def _kind(self, inc, label: str, now: datetime) -> str:
        """continuing: an open incident a scan pass keeps fresh; returning: a recovering or just-resolved one that is back; else new."""
        if inc is None:
            return "new"
        if inc.state in _LIVE:
            return "continuing"
        rec = self.engine.policy.resolve("", label, VULN_FAMILY).recurrence
        if inc.state == "VERIFYING":
            return "returning"
        if inc.state == "RESOLVED" and inc.resolved_at and (now - inc.resolved_at).total_seconds() <= rec.reopen_window_seconds:
            return "returning"
        if inc.state == "TRANSIENT_RESOLVED" and (now - (inc.recovered_at or inc.last_seen)).total_seconds() <= rec.same_episode_seconds:
            return "returning"
        return "new"

    def _plan(self, apps: dict[str, dict], latest: dict, mine: list, now: datetime) -> _Plan:
        cfg, t = self.config, self.config.tickets
        floor = RANK[t.min_severity]
        created = sum(1 for i in mine if i.first_seen >= now - timedelta(days=1))
        open_count = sum(1 for i in latest.values() if i.state in _OPEN)
        remaining = max(0, min(t.max_new_per_day - created, t.max_open - open_count))
        plan = _Plan(budget={"max_new_per_day": t.max_new_per_day, "created_24h": created, "max_open": t.max_open, "open": open_count, "remaining": remaining})
        fresh: list[str] = []
        for key, a in apps.items():
            inc = latest.get(key)
            kind = self._kind(inc, a["label"], now)
            if kind == "continuing":
                plan.state[key] = "ticketed" if inc.ado_id else "ticketing"
            elif not t.enabled:
                plan.state[key] = "disabled"
            elif RANK[a["severity"]] < floor:
                plan.state[key] = "below_threshold"
            elif not any(cfg.ticket_scope(ns) for ns in a["namespaces"]):
                plan.state[key] = "out_of_scope"
            elif kind == "returning":  # reopens the ticket it already has: no new ticket, so no budget
                plan.reopen.append(key)
                plan.state[key] = "dry_run" if cfg.dry_run else "reopening"
            else:
                fresh.append(key)
        for rank, key in enumerate(sorted(fresh, key=lambda k: _priority(apps[k]))):
            if rank >= remaining:
                plan.state[key] = "deferred_budget"
            else:
                plan.open_now.append(key)
                plan.state[key] = "dry_run" if cfg.dry_run else "pending"
        return plan

    # --------------------------------------------------------------- dispatch
    def _counts(self, app: dict) -> Counter:
        return Counter(c["severity"] for c in app["cves"].values())

    def _event(self, app: dict, now: datetime) -> Event:
        counts = self._counts(app)
        summary = (
            f"{app['label']}: {len(app['cves'])} CVE(s) ({counts['critical']} critical, {counts['high']} high) in {len(app['images'])} image(s) "
            f"and {len(app['workloads'])} workload(s); {len(app['tasks'])} remediation task(s)"
        )
        return Event(
            source=SOURCE, source_id=f"{app['key']}@{int(now.timestamp())}", source_key=f"app:{app['key']}", event_time=now,
            cluster=self.cluster, environment=self.environment, workload=app["label"], failure_family=VULN_FAMILY,
            severity=_event_severity(app["severity"]), summary=summary, dependency_id=app["key"],
        )

    def dispatch(self) -> dict:
        """One pass: open or reopen what the limits allow, keep open incidents alive, recover the ones that vanished, tell tickets what changed."""
        cfg = self.config
        if not cfg.enabled:
            return {"enabled": False}
        with self._pass:
            now = self.clock()
            apps = self._apps()
            latest, mine, legacy = self._latest_incidents(apps)
            plan = self._plan(apps, latest, mine, now)
            report = {"enabled": True, "dry_run": cfg.dry_run, "opened": 0, "reopened": 0, "deferred": sum(1 for s in plan.state.values() if s == "deferred_budget"),
                      "would_open": len(plan.open_now) if cfg.dry_run else 0, "recovered": 0, "scope_comments": 0, "task_actions": 0, "superseded": 0}
            if not cfg.dry_run and cfg.tickets.enabled:
                for key in plan.reopen + plan.open_now:
                    result = self.engine.ingest(self._event(apps[key], now))
                    if key in plan.open_now and result.created:
                        report["opened"] += 1
                        with self.store.transaction() as tx:
                            tx.patch_incident(result.incident_id, {"findings": {"vulnerability_app": key}, "last_evidence_hash": _digest(apps[key])})
                    elif key in plan.reopen:
                        report["reopened"] += 1
            if self.freshness()["stale"]:
                report["recoveries_frozen"] = "the register has not been completed recently"
            else:
                floor = RANK[cfg.tickets.min_severity]  # an application stays open while it still has a CVE the ticket was opened for
                listed = {f"app:{k}" for k, a in apps.items() if RANK[a["severity"]] >= floor}
                report["recovered"] = self.engine.reconcile(SOURCE, self.cluster, listed, now)["recovered"]
            latest, mine, legacy = self._latest_incidents(apps)
            if not cfg.dry_run:
                report["scope_comments"] = self._announce_changes(apps, latest, now)
                report["task_actions"] = self._sync_tasks(apps, latest, now)
                report["superseded"] = self._supersede_legacy(apps, legacy, latest, now)
            return report

    def _announce_changes(self, apps: dict[str, dict], latest: dict, now: datetime) -> int:
        """The ticket describes the application when it is opened; when its CVEs or tasks change a comment says so (once per change)."""
        sent = 0
        for key, a in apps.items():
            inc = latest.get(key)
            if inc is None or inc.state not in _LIVE or not inc.ado_id or inc.ado_closed:
                continue
            digest = _digest(a)
            if inc.last_evidence_hash == digest:
                continue
            counts = self._counts(a)
            body = {
                "kind": "vulnerability_app", "label": a["label"], "cves_total": len(a["cves"]), "critical": counts["critical"], "high": counts["high"],
                "images_total": len(a["images"]), "workloads_total": len(a["workloads"]), "tasks": [t["title"] for t in a["tasks"]][:20],
            }
            with self.store.transaction() as tx:
                if inc.last_evidence_hash and self.engine._enqueue(tx, inc, "ado_comment", f"{inc.id}:vapp:{digest}", body, now):
                    sent += 1
                tx.patch_incident(inc.id, {"last_evidence_hash": digest})
        return sent

    def _task_payload(self, inc, app: dict, task: dict) -> dict:
        by_cve: dict[str, tuple[set, set]] = defaultdict(lambda: (set(), set()))
        for f in app["findings"]:
            if f["fixed"] and f["cve_id"] in task["cve_severity"] and f["image_key"] in task["images"]:
                by_cve[f["cve_id"]][0].add(f["package"])
                by_cve[f["cve_id"]][1].add(f["fixed"])
        findings = [
            {"cve_id": c, "severity": task["cve_severity"][c], "title": app["cves"][c]["title"], "url": app["cves"][c]["url"],
             "packages": sorted(by_cve[c][0]), "fixed_versions": sorted(by_cve[c][1])}
            for c in task["cves"][:MAX_APP_CVES]
        ]
        rows = sorted(
            {(f["package"], f["installed"], f["fixed"], f["image_ref"]) for f in app["findings"] if f["fixed"] and f["cve_id"] in task["cve_severity"]
             and (f["image_key"] in task["images"])}
        )[:60]
        return {
            "task_key": task["key"], "title": task["title"], "kind": task["kind"], "app": app["key"], "label": app["label"], "class": app["class"],
            "owner": app["owner"], "environment": self.environment or self.cluster, "cluster": self.cluster, "parent_ado_id": inc.ado_id,
            "cves": findings, "cves_total": len(task["cves"]), "packages": task["packages"],
            "upgrades": [{"package": p, "installed": i, "fixed": f, "image": ref} for p, i, f, ref in rows],
            "images": [app["images"][k]["ref"] for k in task["images"] if k in app["images"]][:MAX_IMAGES_LISTED], "digest": task["digest"],
        }

    def _sync_tasks(self, apps: dict[str, dict], latest: dict, now: datetime) -> int:
        """Keep the Task work items under each open application ticket in step with the register: create what is missing, say what
        changed, close what no longer applies and reopen what came back."""
        known: dict[str, dict[str, dict]] = defaultdict(dict)
        for row in self.store.task_list(self.cluster):
            known[row["app_key"]][row["task_key"]] = row
        sent = 0
        for key, a in apps.items():
            inc = latest.get(key)
            if inc is None or inc.state not in _LIVE or not inc.ado_id or inc.ado_closed:
                continue
            wanted = {t["key"]: t for t in a["tasks"]}
            have = known.get(key, {})
            with self.store.transaction() as tx:
                for tkey, task in wanted.items():
                    row, short = have.get(tkey), _key_hash(tkey)
                    if row is None or not row.get("ado_id"):
                        sent += bool(self.engine._enqueue(tx, inc, "ado_task_create", f"{inc.id}:vtask:{short}:create", self._task_payload(inc, a, task), now))
                    elif row["state"] == _TASK_DONE:
                        body = {**self._task_payload(inc, a, task), "state": "open", "reason": "the CVEs of this task are present again"}
                        sent += bool(self.engine._enqueue(tx, inc, "ado_task_state", f"{inc.id}:vtask:{short}:reopen:{task['digest']}", body, now))
                    elif row["digest"] != task["digest"]:
                        sent += bool(self.engine._enqueue(tx, inc, "ado_task_update", f"{inc.id}:vtask:{short}:update:{task['digest']}", self._task_payload(inc, a, task), now))
                for tkey, row in have.items():
                    if tkey not in wanted and row.get("ado_id") and row["state"] != _TASK_DONE:
                        body = {"app": key, "task_key": tkey, "title": row["title"], "label": a["label"], "state": _TASK_DONE, "reason": "no CVE of this task is reported any more"}
                        sent += bool(self.engine._enqueue(tx, inc, "ado_task_state", f"{inc.id}:vtask:{_key_hash(tkey)}:done:{row['updated_at']:%Y%m%d%H%M%S}", body, now))
        return sent

    def _supersede_legacy(self, apps: dict[str, dict], legacy: list, latest: dict, now: datetime) -> int:
        """A ticket of the per-CVE design says once that tracking moved to the applications; it then recovers like any vanished key."""
        by_cve: dict[str, list[dict]] = defaultdict(list)
        for a in apps.values():
            for cve in a["cves"]:
                by_cve[cve].append(a)
        sent = 0
        for inc in legacy:
            if inc.state not in _OPEN or not inc.ado_id or inc.ado_closed:
                continue
            tickets = []
            for a in by_cve.get(inc.workload, []):
                held = latest.get(a["key"])
                tickets.append({"label": a["label"], "ado_id": held.ado_id if held is not None else None, "ado_url": held.ado_url if held is not None else None})
            with self.store.transaction() as tx:
                sent += bool(self.engine._enqueue(tx, inc, "ado_comment", f"{inc.id}:vsuperseded", {"kind": "vulnerability_superseded", "cve_id": inc.workload, "applications": tickets}, now))
        return sent

    # ------------------------------------------------------ what the outbox tells us
    def task_row(self, app_key: str, task_key: str) -> dict | None:
        return next((r for r in self.store.task_list(self.cluster, app_key) if r["task_key"] == task_key), None)

    def record_task(self, incident_id: str, payload: dict, *, ado_id: str | None, ado_url: str | None, state: str | None = None) -> None:
        """The outbox created, updated or moved a Task work item: remember it and what it said."""
        now = self.clock()
        row = self.task_row(payload["app"], payload["task_key"])
        base = row or {"cluster": self.cluster, "app_key": payload["app"], "task_key": payload["task_key"], "incident_id": incident_id,
                       "ado_id": None, "ado_url": None, "title": payload.get("title", ""), "state": "open", "digest": "", "created_at": now}
        self.store.task_save(
            {**base, "incident_id": incident_id, "ado_id": ado_id or base["ado_id"], "ado_url": ado_url or base["ado_url"],
             "title": payload.get("title") or base["title"], "state": state or base["state"], "digest": payload.get("digest") or base["digest"], "updated_at": now}
        )

    def task_for_fix(self, app_key: str, task_key: str) -> dict | None:
        row = self.task_row(app_key, task_key)
        return row if row and row.get("ado_id") else None

    # ------------------------------------------------------------- fix requests
    def fixes_budget(self, rows: list[dict] | None = None) -> dict:
        rows = self.store.fix_list(self.cluster, limit=1000) if rows is None else rows
        since = self.clock() - timedelta(days=1)
        fix = self.config.remediation
        spent = sum(1 for r in rows if r["status"] in _FIX_SPENT and as_utc(r["requested_at"]) >= since)
        open_now = sum(1 for r in rows if r["status"] in _FIX_IN_FLIGHT)
        return {
            "enabled": fix.enabled, "max_prs_per_day": fix.max_prs_per_day, "created_24h": spent, "max_open_prs": fix.max_open_prs,
            "open": open_now, "remaining": max(0, min(fix.max_prs_per_day - spent, fix.max_open_prs - open_now)),
        }

    def _change(self, app: dict, task: dict, image_key: str, workload: dict, inc, requested_by: str, instruction: str) -> dict:
        """What the code analyser is asked: the facts of one task in the shape of an incident, the application's ticket as the anchor."""
        ref = app["images"][image_key]["ref"]
        wanted = [f for f in app["findings"] if f["image_key"] == image_key and f["cve_id"] in task["cve_severity"] and f["fixed"]]
        causes = [
            f"{f['cve_id']} ({f['severity'].upper()}): {f['package']} {f['installed']} in image {ref} is vulnerable, fixed in {f['fixed']}"
            for f in sorted(wanted, key=lambda f: (-RANK[f["severity"]], f["cve_id"], f["package"]))
        ][:20]
        upgrades = sorted({(f["package"], _highest({f["fixed"]})) for f in wanted})
        if task["kind"] == "os":
            how = (
                f"Rebuild image {ref} from a base image that already ships the fixed OS packages ({', '.join(f'{p} {v}' for p, v in upgrades[:8])}), "
                "or make its build install the current package versions."
            )
        elif task["kind"] == "package":
            package = upgrades[0][0]
            fixed = task["packages"].get(package) or upgrades[0][1]
            if task.get("provenance"):
                how = (
                    f"{package} {fixed} or newer must come from a new release of the program: {task['provenance']}. Find the Dockerfile step that adds the program "
                    f"and raise its release (the Go runtime needs a release built with Go {fixed} or newer); {package} is in no requirements or lock file."
                )
            else:
                how = f"Upgrade {package} to {fixed} in the sources that build image {ref} (requirements, lock file, Dockerfile or chart value)."
        else:
            how = f"Update {app['label']} (image {ref}) to a release that contains the fixed packages ({', '.join(f'{p} {v}' for p, v in upgrades[:8])}): raise its image tag or chart version."
        recommendations = [how]
        wish = " ".join(instruction.split())[:300]
        if wish:  # the person's own words go first, as quoted data
            recommendations.insert(0, f"Requested by {requested_by or 'an operator'}: {wish}")
        return {
            "incident_id": inc.id,
            "evidence_hash": hashlib.sha256(f"{app['key']}|{task['key']}|{image_key}".encode()).hexdigest()[:16],
            "ado_id": inc.ado_id,
            "environment": self.environment,
            "cluster": self.cluster,
            "namespace": workload["namespace"],
            "workload": workload["name"],
            "failure_family": VULN_FAMILY,
            "severity": _event_severity(task["severity"]),
            "summary": f"{task['title']} ({len(task['cves'])} CVE(s)) in image {ref}"[:400],
            "affected_pods": [],
            "findings": {
                "root_causes": causes or [f"{task['title']}: image {ref} is vulnerable"],
                "recommendations": recommendations,
                "confidence": "high",
                "evidence": [{"agent": "trivy", "finding": f"Trivy Operator reports {len(task['cves'])} CVE(s) in {ref} that this task clears"}],
                "investigation_status": "complete",
            },
        }

    def request_fix(self, app_key: str, task_key: str, *, image: str = "", requested_by: str = "", instruction: str = "", source: str = "ui") -> dict:
        """A person asks for the pull request that carries out one task of an application: one request per image it applies to, each
        inside the limits. The code analyser still decides, through its runbooks and the repository map, whether and where anything changes."""
        cfg = self.config
        if not (cfg.enabled and cfg.remediation.enabled):
            return {"status": "disabled", "detail": "fix requests are not enabled for this cluster"}
        if self.engine.mode != "active":
            return {"status": "disabled", "detail": "the incident engine is not in active mode"}
        now = self.clock()
        apps = self._apps()
        app = apps.get(app_key)
        if app is None:
            return {"status": "not_found", "detail": "no such application in the register"}
        task = next((t for t in app["tasks"] if t["key"] == task_key), None)
        if task is None:
            return {"status": "not_found", "detail": "that application has no such task (the CVE may be fixed, or has no fixed version)"}
        latest, _, _ = self._latest_incidents(apps)
        inc = latest.get(app_key)
        if inc is None or inc.state not in _OPEN or not inc.ado_id:
            return {"status": "no_ticket", "detail": "a fix is only requested for an application that has a ticket"}
        wanted = sorted(((k, app["images"][k]) for k in task["images"] if k in app["images"] and (not image or image in (app["images"][k]["ref"], k))), key=lambda kv: kv[1]["ref"])
        if not wanted:
            return {"status": "nothing_to_fix", "detail": "that image does not run this application's task"}
        results = []
        for key, img in wanted:
            rows = self.store.fix_list(self.cluster, limit=1000)
            results.append(self._request_one(app, task, key, img, inc, rows, now, requested_by, instruction, source))
        asked = [r for r in results if r["status"] == "requested"]
        return {"status": "requested" if asked else results[0]["status"] if len(results) == 1 else "refused", "requests": results}

    def _request_one(self, app: dict, task: dict, key: str, img: dict, inc, rows: list[dict], now: datetime, requested_by: str, instruction: str, source: str) -> dict:
        fix = self.config.remediation
        result = {"image": img["ref"]}
        workload = next((w for w in img["workloads"] if self.config.remediation_scope(w["namespace"])), None)
        if workload is None:
            return {**result, "status": "out_of_scope", "detail": "no workload of this image is in a namespace fix requests may touch"}
        mine = [r for r in rows if r["app_key"] == app["key"] and r["task_key"] == task["key"] and r["image_key"] == key]
        live = next((r for r in mine if r["status"] in _FIX_IN_FLIGHT), None)
        if live:
            return {**result, "status": "exists", "fix_id": live["id"], "pr_url": live.get("pr_url"), "detail": "a fix is already being made or waits for review"}
        cooled = next((r for r in mine if r["status"] == "abandoned" and as_utc(r["updated_at"]) >= now - timedelta(days=fix.cooldown_days_after_abandon)), None)
        if cooled:
            return {**result, "status": "cooldown", "detail": f"the last pull request for this task was abandoned; asking again is possible after {fix.cooldown_days_after_abandon} days"}
        budget = self.fixes_budget(rows)
        if budget["created_24h"] >= fix.max_prs_per_day:
            return {**result, "status": "over_budget", "detail": f"{fix.max_prs_per_day} fix requests were made in the last 24 hours"}
        if budget["open"] >= fix.max_open_prs:
            held = ", ".join(f"PR #{r['pr_id']}" if r["pr_id"] is not None else f"{r['image_ref'].rsplit('/', 1)[-1][:40]} (being made)" for r in rows if r["status"] in _FIX_IN_FLIGHT)
            return {**result, "status": "capacity", "detail": f"{fix.max_open_prs} fix pull requests are already open or being made ({held}); merge or abandon one first"[:300]}
        who = "".join(c for c in requested_by if c.isprintable()).strip()[:120]  # an audit field: the address must stay readable
        fix_id = f"FIX-{now:%Y%m%d}-{secrets.token_hex(4).upper()}"
        action = "vuln_propose" if self.proposals else "vuln_fix"  # the agent proposes first; without strands the task's own advice goes straight to the analyser
        self.store.fix_insert(
            {
                "id": fix_id, "cluster": self.cluster, "app_key": app["key"], "task_key": task["key"], "image_key": key, "image_ref": img["ref"],
                "namespace": workload["namespace"], "workload": workload["name"], "incident_id": inc.id, "ado_id": inc.ado_id,
                "status": "proposing" if self.proposals else "requested",
                "detail": "", "proposal": "", "evidence": "", "fix_round": 1, "repository": None, "branch": None, "pr_id": None, "pr_url": None, "recipe": None, "requested_by": who, "source": source,
                "requested_at": now, "updated_at": now,
            }
        )
        payload = {
            "fix_id": fix_id, "app": app["key"], "task_key": task["key"], "label": app["label"], "image_class": app["class"], "kind": task["kind"], "title": task["title"],
            "ecosystem": task.get("ecosystem", ""), "provenance": task.get("provenance", ""),
            "image": img["ref"], "change": self._change(app, task, key, workload, inc, who, instruction),
        }
        try:
            with self.store.transaction() as tx:
                self.engine._enqueue(tx, inc, action, f"{inc.id}:{'vprop' if self.proposals else 'vfix'}:{fix_id}", payload, now)
                tx.add_event(inc.id, now, "fix_requested", "operator", {"fix_id": fix_id, "task": task["key"], "image": img["ref"], "requested_by": who})
        except Exception:
            self.store.fix_update(fix_id, {"status": "error", "detail": "the request could not be queued"}, now)
            raise
        asked = "the CVE Remediation Agent was asked for a proposal and the code analyser follows" if self.proposals else "the code analyser was asked"
        return {**result, "status": "requested", "fix_id": fix_id, "detail": f"{asked}; the pull request appears on the ticket within minutes"}

    def record_proposal(self, fix_id: str, proposal: str) -> None:
        """The agent's proposal is kept on the fix request and the request moves on to the code analyser."""
        self.store.fix_update(fix_id, {"proposal": proposal[:400], "status": "requested"}, self.clock())

    def record_revision(self, fix_id: str, evidence: str) -> None:
        """The code analyser read the repository and does not agree with the proposal: what it found is kept and the agent proposes once more."""
        self.store.fix_update(fix_id, {"evidence": evidence[:300], "fix_round": 2, "status": "proposing", "detail": ""}, self.clock())

    def record_fix_result(self, fix_id: str, result: dict) -> None:
        """What the code analyser answered: a pull request, a dry-run diff, or the reason nothing changes."""
        fields: dict = {"status": str(result.get("status") or "unknown")[:40], "detail": str(result.get("detail") or "")[:300]}
        for name in ("repository", "branch", "recipe"):
            if result.get(name):
                fields[name] = str(result[name])[:200]
        try:
            if result.get("pr_id") is not None:
                fields["pr_id"], fields["pr_url"] = int(result["pr_id"]), result.get("pr_url")
        except (TypeError, ValueError):
            pass
        self.store.fix_update(fix_id, fields, self.clock())

    def reconcile_fixes(self, code, limit: int = 100) -> dict:
        """Follow each open fix pull request to its end: merged or abandoned, and say so on the ticket."""
        changed = 0
        for row in self.store.fix_list(self.cluster, status="pr_open", limit=limit):
            if row["pr_id"] is None:
                continue
            try:
                state = code.pull_request(row["pr_id"], row["repository"]).get("status")
            except DeliveryError as exc:
                LOG.warning("vuln_fix_poll_failed fix=%s pr=%s error=%s", row["id"], row["pr_id"], exc)
                continue
            if state not in ("merged", "abandoned"):
                continue
            now = self.clock()
            self.store.fix_update(row["id"], {"status": state}, now)
            if row["incident_id"] and row["ado_id"]:
                body = {"kind": "code_change_state", "incident_id": row["incident_id"], "outcome": state, "pr_id": row["pr_id"], "pr_url": row["pr_url"]}
                with self.store.transaction() as tx:
                    tx.enqueue_outbox(row["incident_id"], "ado_comment", f"{row['incident_id']}:vfix:{row['id']}:{state}", body, "pending", now)
            changed += 1
        return {"vuln_fixes_updated": changed}

    # ------------------------------------------------------------------- views
    def _snapshot(self):
        now = self.clock()
        aggs = self._aggregate()
        apps = self._apps()
        latest, mine, _ = self._latest_incidents(apps)
        plan = self._plan(apps, latest, mine, now)
        for row in self.store.fix_list(self.cluster, limit=1000):
            plan.fixes.setdefault(row["app_key"], []).append(_fix_view(row))
        for row in self.store.task_list(self.cluster):
            plan.tasks.setdefault(row["app_key"], {})[row["task_key"]] = row
        return aggs, apps, latest, plan

    def _ticket(self, app_key: str, plan: _Plan, latest: dict) -> dict:
        inc = latest.get(app_key)
        ticket = {"state": plan.state.get(app_key, "disabled")}
        if inc is not None:
            ticket.update(incident_id=inc.id, incident_state=inc.state, ado_id=inc.ado_id, ado_url=inc.ado_url)
        return ticket

    def _app_view(self, a: dict, plan: _Plan, latest: dict, *, cves: bool = True) -> dict:
        counts = self._counts(a)
        rows = plan.tasks.get(a["key"], {})
        fixes = plan.fixes.get(a["key"], [])
        tasks = []
        for t in a["tasks"]:
            row = rows.get(t["key"]) or {}
            tasks.append(
                {
                    "key": t["key"], "title": t["title"], "kind": t["kind"], "severity": t["severity"], "cves": t["cves"][:MAX_TASK_CVES_LISTED],
                    "cves_total": len(t["cves"]), "packages": t["packages"], "ecosystem": t["ecosystem"], "provenance": t["provenance"], "ado_id": row.get("ado_id"), "ado_url": row.get("ado_url"),
                    "state": row.get("state") or "", "fixes": [f for f in fixes if f["task"] == t["key"]][:MAX_FIXES_LISTED],
                }
            )
        workloads = sorted(a["workloads"])
        tags = sorted({t for i in a["images"].values() if (t := tag_of(i["ref"]))})
        view = {
            "key": a["key"], "label": a["label"], "class": a["class"], "owner": a["owner"], "severity": a["severity"], "exposed": a["exposed"],
            "namespaces": a["namespaces"], "workloads": [f"{ns}/{name}" for ns, name in workloads[:MAX_WORKLOADS_LISTED]], "workloads_total": len(workloads),
            "images": [{"ref": i["ref"], "class": i["class"]} for i in sorted(a["images"].values(), key=lambda i: i["ref"])[:MAX_IMAGES_LISTED]],
            "images_total": len(a["images"]), "tags": tags,
            "counts": {s: counts.get(s, 0) for s in SEVERITIES if counts.get(s, 0) or s in ("critical", "high")},
            "cves_total": len(a["cves"]), "fixable": sum(1 for c in a["cves"].values() if c["fixed_versions"]),
            "ticket": self._ticket(a["key"], plan, latest), "tasks": tasks,
            "first_seen": as_utc(a["first_seen"]).isoformat(), "last_seen": as_utc(a["last_seen"]).isoformat(),
        }
        if cves:
            ordered = sorted(a["cves"].values(), key=lambda c: (-RANK[c["severity"]], -(c["cvss"] or 0.0), c["cve_id"]))
            view["cves"] = [
                {"cve_id": c["cve_id"], "severity": c["severity"], "cvss": c["cvss"], "title": c["title"], "url": c["url"], "packages": sorted(c["packages"]),
                 "fixed_versions": sorted(c["fixed_versions"])}
                for c in ordered[:MAX_APP_CVES]
            ]
        return view

    def ticket_detail(self, app_key: str) -> dict | None:
        """What a ticket says about an application, read at delivery time so it is as current as the register."""
        a = self._apps().get(app_key)
        return self._ticket_body(a) if a else None

    def ticket_detail_for(self, inc) -> dict | None:
        """The same for an incident: by the application it was opened for, or, when that is not recorded yet, by its fingerprint."""
        apps = self._apps()
        key = (inc.findings or {}).get("vulnerability_app")
        if key is None:
            key = next((k for k, a in apps.items() if self._fingerprint(a) == inc.fingerprint), None)
        return self._ticket_body(apps[key]) if key in apps else None

    def _ticket_body(self, a: dict) -> dict:
        counts = self._counts(a)
        ordered = sorted(a["cves"].values(), key=lambda c: (-RANK[c["severity"]], -(c["cvss"] or 0.0), c["cve_id"]))
        task_of = {c: t["title"] for t in a["tasks"] for c in t["cves"]}
        return {
            "key": a["key"], "label": a["label"], "class": a["class"], "owner": a["owner"], "exposed": a["exposed"], "namespaces": a["namespaces"],
            "workloads": [f"{ns}/{name}" for ns, name in sorted(a["workloads"])][:20], "workloads_total": len(a["workloads"]),
            "images": [i["ref"] for i in sorted(a["images"].values(), key=lambda i: i["ref"])][:MAX_IMAGES_LISTED], "images_total": len(a["images"]),
            "counts": {s: counts.get(s, 0) for s in SEVERITIES if counts.get(s, 0)}, "first_seen": as_utc(a["first_seen"]).isoformat(),
            "tasks": [{"title": t["title"], "cves_total": len(t["cves"]), "kind": t["kind"]} for t in a["tasks"]],
            "cves": [
                {"cve_id": c["cve_id"], "severity": c["severity"], "cvss": c["cvss"], "title": c["title"], "url": c["url"], "packages": sorted(c["packages"]),
                 "fixed_versions": sorted(c["fixed_versions"]), "task": task_of.get(c["cve_id"], "")}
                for c in ordered[:MAX_APP_CVES]
            ],
            "cves_total": len(a["cves"]), "unfixable": sum(1 for c in a["cves"].values() if not c["fixed_versions"]),
        }

    def summary(self) -> dict:
        cfg = self.config
        aggs, apps, latest, plan = self._snapshot()
        images = self.store.vuln_images(self.cluster)
        findings = Counter()
        for img in images:
            findings.update({s: n for s, n in (img["severity_counts"] or {}).items() if isinstance(n, int)})
        return {
            "cluster": self.cluster,
            "environment": self.environment,
            "enabled": cfg.enabled,
            "dry_run": cfg.dry_run,
            "scope": {
                "namespaces_include": list(cfg.namespaces_include), "namespaces_exclude": list(cfg.namespaces_exclude),
                "image_classes": list(cfg.image_classes), "register_min_severity": cfg.register_min_severity,
            },
            "freshness": self.freshness(),
            "images": {"total": len(images), "by_class": dict(Counter(i["image_class"] for i in images))},
            "applications": {"total": len(apps), "by_class": dict(Counter(a["class"] for a in apps.values()))},
            "cves_by_severity": dict(Counter(a["severity"] for a in aggs.values())),
            "findings_by_severity": dict(findings),
            "fixable": sum(1 for a in aggs.values() if a["fixable"]),
            "tickets": {
                "enabled": cfg.tickets.enabled, "min_severity": cfg.tickets.min_severity, **plan.budget,
                "by_state": dict(Counter(plan.state.values())),
            },
            "fixes": {**self.fixes_budget(), "by_status": dict(Counter(f["status"] for rows in plan.fixes.values() for f in rows))},
        }

    def _item(self, a: dict, plan: _Plan, latest: dict, apps: dict[str, dict], images: int = MAX_IMAGES_LISTED) -> dict:
        shown = sorted(a["images"].values(), key=lambda i: i["ref"])[:images]
        holders = [x for x in apps.values() if a["cve_id"] in x["cves"]]
        tickets, fixes = [], []
        for app in sorted(holders, key=lambda x: x["label"]):
            tickets.append({"app": app["key"], "label": app["label"], **self._ticket(app["key"], plan, latest)})
            for task in app["tasks"]:
                if a["cve_id"] in task["cves"]:
                    fixes += [f for f in plan.fixes.get(app["key"], []) if f["task"] == task["key"]][:MAX_FIXES_LISTED]
        best = min((t["state"] for t in tickets), key=lambda s: _STATE_ORDER.index(s) if s in _STATE_ORDER else len(_STATE_ORDER), default="disabled")
        first = next((t for t in tickets if t["state"] == best), {})
        ticket = {"state": best, **{k: first[k] for k in ("incident_id", "incident_state", "ado_id", "ado_url") if k in first}}
        return {
            "cve_id": a["cve_id"], "severity": a["severity"], "cvss": a["cvss"], "title": a["title"], "url": a["url"],
            "fixable": a["fixable"], "fixed_versions": sorted(a["fixed_versions"]), "packages": sorted(a["packages"]),
            "images_total": len(a["images"]), "workloads_total": a["workload_count"], "exposed": a["exposed"],
            "first_seen": as_utc(a["first_seen"]).isoformat(), "last_seen": as_utc(a["last_seen"]).isoformat(),
            "images": [
                {"ref": i["ref"], "class": i["class"], "packages": sorted(i["packages"]), "fixed_versions": sorted(i["fixed_versions"]),
                 "workloads_total": len(i["workloads"]), "workloads": [f"{w['namespace']}/{w['name']}" for w in i["workloads"][:MAX_WORKLOADS_LISTED]]}
                for i in shown
            ],
            "namespaces": a["namespaces"], "ticket": ticket, "tickets": tickets, "fixes": fixes[:MAX_FIXES_LISTED],
        }

    def listing(self, *, severity=None, image_class=None, namespace=None, fixable=None, status=None, q=None, limit=100, cursor=0) -> dict:
        aggs, apps, latest, plan = self._snapshot()
        needle = (q or "").lower()
        states: dict[str, set[str]] = defaultdict(set)
        for app in apps.values():
            for cve in app["cves"]:
                states[cve].add(plan.state.get(app["key"], "disabled"))

        def keep(a: dict) -> bool:
            if severity and a["severity"] != severity:
                return False
            if image_class and not any(i["class"] == image_class for i in a["images"].values()):
                return False
            if namespace and namespace not in a["namespaces"]:
                return False
            if fixable is not None and a["fixable"] != fixable:
                return False
            if status and status not in states.get(a["cve_id"], ()):
                return False
            if needle and not (needle in a["cve_id"].lower() or any(needle in p.lower() for p in a["packages"]) or any(needle in i["ref"].lower() for i in a["images"].values())):
                return False
            return True

        rows = sorted((a for a in aggs.values() if keep(a)), key=lambda a: (-RANK[a["severity"]], -int(a["exposed"]), -int(a["fixable"]), -(a["cvss"] or 0.0), a["first_seen"], a["cve_id"]))
        page = rows[cursor : cursor + limit]
        end = cursor + len(page)
        return {
            "count": len(page), "total": len(rows), "next_cursor": end if end < len(rows) else None,
            "vulnerabilities": [self._item(a, plan, latest, apps) for a in page],
        }

    def detail(self, cve_id: str) -> dict | None:
        aggs, apps, latest, plan = self._snapshot()
        a = aggs.get(cve_id)
        if a is None:
            return None
        return self._item(a, plan, latest, apps, images=10_000)

    def apps_listing(self, *, severity=None, image_class=None, namespace=None, status=None, q=None, limit=100, cursor=0, cves: bool = True) -> dict:
        _, apps, latest, plan = self._snapshot()
        needle = (q or "").lower()

        def keep(a: dict) -> bool:
            if severity and a["severity"] != severity:
                return False
            if image_class and a["class"] != image_class:
                return False
            if namespace and namespace not in a["namespaces"]:
                return False
            if status and plan.state.get(a["key"]) != status:
                return False
            if needle and not (needle in a["key"].lower() or needle in a["owner"].lower() or any(needle in c.lower() for c in a["cves"])
                               or any(needle in p.lower() for c in a["cves"].values() for p in c["packages"])):
                return False
            return True

        order = {k: i for i, k in enumerate(sorted(apps, key=lambda k: _priority(apps[k])))}
        rows = sorted((a for a in apps.values() if keep(a)), key=lambda a: (-RANK[a["severity"]], order[a["key"]]))
        page = rows[cursor : cursor + limit]
        end = cursor + len(page)
        return {
            "count": len(page), "total": len(rows), "next_cursor": end if end < len(rows) else None,
            "applications": [self._app_view(a, plan, latest, cves=cves) for a in page],
        }

    def app_detail(self, app_key: str) -> dict | None:
        _, apps, latest, plan = self._snapshot()
        a = apps.get(app_key)
        return self._app_view(a, plan, latest) if a else None

    def fix_requests(self, *, app_key: str | None = None, task_key: str | None = None, status: str | None = None, limit: int = 100) -> dict:
        rows = self.store.fix_list(self.cluster, app_key=app_key, task_key=task_key, status=status, limit=limit)
        return {"count": len(rows), "budget": self.fixes_budget(), "fix_requests": [_fix_view(r) for r in rows]}

    def images(self) -> list[dict]:
        found = Counter(r["image_key"] for r in self.store.vuln_rows(self.cluster))
        return [
            {
                "ref": i["image_ref"], "app": repo_of(i["image_ref"]), "class": i["image_class"], "workloads_total": len(i["workloads"]),
                "workloads": [f"{w['namespace']}/{w['name']}" for w in i["workloads"][:MAX_WORKLOADS_LISTED]],
                "counts": i["severity_counts"], "findings_in_register": found.get(i["image_key"], 0),
                "scanned_at": i["scanned_at"].isoformat() if i["scanned_at"] else None,
            }
            for i in self.store.vuln_images(self.cluster)
        ]
