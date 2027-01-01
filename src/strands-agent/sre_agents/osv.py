"""Read package ranges from OSV for the public CVE IDs in one fix request."""

import http.client
import json
import re
from concurrent.futures import ThreadPoolExecutor
from functools import cache

from strands import tool

_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
_MAX_BYTES = 512 * 1024


def finding_ids(causes: list) -> tuple[str, ...]:
    # The engine prefixes each scanner finding with its ID. Never parse operator instructions.
    ids = (line.partition(" ")[0] for line in causes[:20] if isinstance(line, str))
    return tuple(dict.fromkeys(value for value in ids if _CVE.fullmatch(value)))


def lookup(cve: str) -> dict:
    if not _CVE.fullmatch(cve):
        raise ValueError("expected a public CVE ID")
    connection = http.client.HTTPSConnection("api.osv.dev", timeout=4)
    try:
        connection.request("GET", f"/v1/vulns/{cve}")
        response = connection.getresponse()
        if response.status != 200:
            return {"id": cve, "status": "not_found" if response.status == 404 else "unavailable", "http_status": response.status}
        body = response.read(_MAX_BYTES + 1)
        if len(body) > _MAX_BYTES:
            return {"id": cve, "status": "oversized"}
        record = json.loads(body)
        if record["id"] != cve or record.get("withdrawn"):
            return {"id": cve, "status": "mismatch_or_withdrawn"}
        packages = []
        for item in record.get("affected", []):
            package = item.get("package") or {}
            for entry in item.get("ranges", []):
                if package.get("name") and package.get("ecosystem") and entry["type"] in ("SEMVER", "ECOSYSTEM"):
                    events = [{k: v for k, v in event.items() if k in ("introduced", "fixed", "last_affected", "limit")} for event in entry["events"]]
                    packages.append({"name": package["name"], "ecosystem": package["ecosystem"], "type": entry["type"], "events": events})
        if len(json.dumps(packages)) > 2500:
            return {"id": cve, "status": "too_many_ranges"}
        return {"id": cve, "status": "ok" if packages else "no_package_ranges", "packages": packages}
    except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        return {"id": cve, "status": "unavailable", "reason": type(exc).__name__}
    finally:
        connection.close()


def make_osv_tool(ids: tuple[str, ...], checked: list[dict]):
    @tool
    @cache
    def lookup_osv() -> list[dict]:
        """Check OSV for the public CVEs in this fix request. Takes no URLs or other input."""
        with ThreadPoolExecutor(max_workers=4) as pool:
            rows = list(pool.map(lookup, ids))
        checked.extend(rows)
        return rows

    return lookup_osv
