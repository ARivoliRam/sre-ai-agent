"""Known vulnerabilities of the NuGet packages a repository references, from OSV (api.osv.dev, public data, only package names and versions are sent)."""
from __future__ import annotations

import json
import re
import urllib.request
from typing import Callable

HOST = "https://api.osv.dev"
BATCH = 500
MAX_DETAILS = 60
MAX_BYTES = 2 * 1024 * 1024
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:\-]{2,60}$")
_SEVERITY = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}
_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unknown": 4}


def _send(url: str, body: dict | None) -> dict:
    request = urllib.request.Request(url, data=json.dumps(body).encode() if body is not None else None, method="POST" if body is not None else "GET", headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=15) as response:
        raw = response.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("OSV answered with too much data")
    return json.loads(raw)


def _severity(record: dict) -> str:
    label = str((record.get("database_specific") or {}).get("severity", "")).upper()
    return _SEVERITY.get(label, "unknown")


def _fixed(record: dict, package: str) -> list[str]:
    out: list[str] = []
    for item in record.get("affected") or []:
        if str((item.get("package") or {}).get("name", "")).lower() != package.lower():
            continue
        for entry in item.get("ranges") or []:
            out += [str(e["fixed"]) for e in entry.get("events") or [] if e.get("fixed")]
    return list(dict.fromkeys(out))


def scan(packages: list[tuple[str, str]], send: Callable[[str, dict | None], dict] = _send) -> dict:
    """The vulnerabilities of (package, version) pairs, each with its severity, aliases (CVE) and the versions that fix it."""
    unique = list(dict.fromkeys(packages))
    hits: dict[tuple[str, str], list[str]] = {}
    for start in range(0, len(unique), BATCH):
        chunk = unique[start : start + BATCH]
        answer = send(f"{HOST}/v1/querybatch", {"queries": [{"package": {"name": name, "ecosystem": "NuGet"}, "version": version} for name, version in chunk]})
        for pair, result in zip(chunk, answer.get("results") or []):
            ids = [v["id"] for v in result.get("vulns") or [] if isinstance(v.get("id"), str) and _ID.match(v["id"])]
            if ids:
                hits[pair] = ids
    wanted = list(dict.fromkeys(i for ids in hits.values() for i in ids))
    records: dict[str, dict] = {}
    for vuln_id in wanted[:MAX_DETAILS]:
        try:
            records[vuln_id] = send(f"{HOST}/v1/vulns/{vuln_id}", None)
        except (OSError, ValueError):
            continue
    rows = []
    for (name, version), ids in sorted(hits.items()):
        found = []
        for vuln_id in ids:
            record = records.get(vuln_id) or {}
            aliases = [a for a in record.get("aliases") or [] if isinstance(a, str)][:5]
            found.append({"id": vuln_id, "aliases": aliases, "severity": _severity(record), "summary": str(record.get("summary", ""))[:200], "fixed_in": _fixed(record, name)})
        found.sort(key=lambda f: (_ORDER[f["severity"]], f["id"]))
        rows.append({"package": name, "version": version, "vulnerabilities": found, "worst": found[0]["severity"]})
    rows.sort(key=lambda r: (_ORDER[r["worst"]], r["package"]))
    counts = {s: sum(1 for r in rows for v in r["vulnerabilities"] if v["severity"] == s) for s in _ORDER}
    return {"checked": len(unique), "vulnerable_packages": len(rows), "counts": counts, "packages": rows, **({"details_truncated": True} if len(wanted) > MAX_DETAILS else {})}
