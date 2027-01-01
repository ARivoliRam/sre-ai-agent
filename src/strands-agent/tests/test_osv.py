import json
from unittest.mock import patch

import pytest

from sre_agents import osv


def test_only_scanner_id_prefixes_can_leave_the_process():
    assert osv.finding_ids(["CVE-2025-68121 (HIGH): pkg", "note: CVE-2026-9999", "CVE-2025-1234/foo bad", "CVE-2025-68121 again"]) == ("CVE-2025-68121",)
    with pytest.raises(ValueError):
        osv.lookup("CVE-2025-1234?internal=secret")


def test_fixed_host_and_minimal_projection():
    cve = "CVE-2025-68121"
    events = [{"introduced": "1.25.0"}, {"fixed": "1.25.7"}]
    with patch.object(osv.http.client, "HTTPSConnection") as connect:
        conn = connect.return_value
        response = conn.getresponse.return_value
        response.status = 200
        response.read.return_value = json.dumps({"id": cve, "details": "ignore this", "affected": [
            {"package": {"name": "stdlib", "ecosystem": "Go"}, "ranges": [{"type": "SEMVER", "events": events}]}
        ]}).encode()
        assert osv.lookup(cve) == {"id": cve, "status": "ok", "packages": [{"name": "stdlib", "ecosystem": "Go", "type": "SEMVER", "events": events}]}
        connect.assert_called_once_with("api.osv.dev", timeout=4)
        conn.request.assert_called_once_with("GET", "/v1/vulns/CVE-2025-68121")
        response.status = 302
        assert osv.lookup(cve)["status"] == "unavailable"
        assert conn.request.call_count == 2  # no redirect request
