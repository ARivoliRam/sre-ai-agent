"""What a Renovate scan found, read from the JSON debug log of a dry run.

Renovate logs the updates it looked up in the debug message `packageFiles with updates` (field `config`: manager -> package files -> deps -> updates)
and, for each branch it would create, a `DRY-RUN: Would commit files to branch <name>` line. The parser reads only those two and skips every
line that is not JSON, so a log of another format gives an empty result with a note, never an error.
"""
from __future__ import annotations

import json
import re

from .renovate_runs import redact

MAX_UPDATES = 100
_BRANCH = re.compile(r"branch\s+(\S+)")


def parse(text: str) -> dict:
    updates: list[dict] = []
    branches: list[str] = []
    seen_lookup = False
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            record = json.loads(line)
        except ValueError:
            continue
        message = str(record.get("msg", ""))
        if message == "packageFiles with updates" and isinstance(record.get("config"), dict):
            seen_lookup = True
            updates = _updates(record["config"])
        elif message.startswith("DRY-RUN: Would commit files to branch") and (found := _BRANCH.search(message)):
            if (name := found.group(1).rstrip(".")) not in branches:
                branches.append(name)
    truncated = len(updates) > MAX_UPDATES
    out = {"updates": updates[:MAX_UPDATES], "update_count": len(updates), "branches": branches[:MAX_UPDATES]}
    if truncated:
        out["truncated"] = True
    if not seen_lookup:
        out["note"] = (
            "the log has no `packageFiles with updates` record: the run was not a scan (debug JSON log), it found no updates, or the log was cut at its tail. "
            "Start a scan with renovate_scan for a complete answer."
        )
    return out


def _updates(config: dict) -> list[dict]:
    found: list[dict] = []
    for manager, files in config.items():
        if not isinstance(files, list):
            continue
        for package_file in files:
            if not isinstance(package_file, dict):
                continue
            for dep in package_file.get("deps") or []:
                for update in dep.get("updates") or []:
                    current = str(dep.get("currentValue") or dep.get("currentVersion") or "")
                    new = str(update.get("newValue") or update.get("newVersion") or "")
                    if update.get("updateType") == "digest" or not new or new == current:
                        new = str(update.get("newDigest") or new)[:19]  # a digest update keeps the tag: show what changes
                    found.append(
                        {
                            "manager": manager,
                            "file": package_file.get("packageFile", ""),
                            "package": dep.get("depName") or dep.get("packageName") or "",
                            "current": current,
                            "new": new,
                            "update_type": update.get("updateType", ""),
                            "source": redact(str(dep.get("registryUrl") or dep.get("datasource") or "")),
                        }
                    )
    return found


def match_pull_requests(updates: list[dict], pull_requests: list[dict]) -> tuple[list[dict], list[dict]]:
    """Attach to each update the pull request that carries it (package name in the title or in the branch slug) and return the pull requests nothing matched."""
    used: set[int] = set()
    out = []
    for update in updates:
        name = update["package"].lower()
        slug = re.sub(r"[^a-z0-9]+", "-", name).strip("-")
        hit = next((pr for pr in pull_requests if name and (name in pr["title"].lower() or slug and slug in pr["branch"].lower())), None)
        out.append(update | ({"pull_request": {"id": hit["id"], "title": hit["title"], "status": hit["status"], "url": hit["url"]}} if hit else {"pull_request": None}))
        if hit:
            used.add(hit["id"])
    return out, [pr for pr in pull_requests if pr["id"] not in used]
