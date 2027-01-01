"""Verify local OpenShell credential handling with a fake kubectl."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


RUNTIME = Path(__file__).resolve().parents[2] / "terraform/modules/sre-agent/files/openshell/local-analyser.sh"


class LocalAnalyser(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.log = self.root / "calls"
        self.data = self.root / "data"
        tool = self.root / "kubectl"
        tool.write_text(r"""#!/bin/bash
set -eu
[[ "$1" == --context && "$2" == docker-desktop ]]
echo "$*" >> "$LOG"
case "$*" in
  *"get secret tars-github"*) exit 0 ;;
  *"get secret openshell-client-tls -o json"*)
    echo '{"type":"kubernetes.io/tls","data":{"ca.crt":"ca","tls.crt":"cert","tls.key":"private-fixture","ignored":"extra"}}' ;;
  *"get secret openshell-client-tls"*) printf '%s' "$OWNER" ;;
  *"create -f -"*|*"apply --server-side"*) cat > "$DATA" ;;
esac
""")
        tool.chmod(0o700)

    def invoke(self, command, owner=""):
        return subprocess.run(
            ["bash", str(RUNTIME), command, "sre-local"], capture_output=True, text=True,
            env=dict(os.environ, PATH=f"{self.root}:/usr/bin:/bin", LOG=str(self.log), DATA=str(self.data), OWNER=owner),
        )

    def test_missing_token_stops_before_probes(self):
        self.assertNotEqual(self.invoke("prepare").returncode, 0)
        self.assertEqual(len(self.log.read_text().splitlines()), 1)

    def test_only_client_material_is_copied(self):
        result = self.invoke("tls")
        self.assertEqual(result.returncode, 0, result.stderr)
        body = json.loads(self.data.read_text())
        self.assertEqual(set(body["data"]), {"ca.crt", "tls.crt", "tls.key"})
        self.assertEqual(body["metadata"]["labels"]["tars-client"], "code-analyser")
        self.assertNotIn("private-fixture", result.stdout + result.stderr + self.log.read_text())

    def test_unmanaged_secret_is_preserved(self):
        self.assertNotEqual(self.invoke("tls", "other").returncode, 0)
        self.assertFalse(self.data.exists())
        self.assertEqual(self.invoke("remove-tls", "other").returncode, 0)
        self.assertNotIn("delete secret", self.log.read_text())

    def test_managed_secret_can_be_cleaned_up(self):
        self.assertEqual(self.invoke("remove-tls", "code-analyser").returncode, 0)
        self.assertIn("-n sre-local delete secret openshell-client-tls", self.log.read_text())
