import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class SessionTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        executable = Path(self.directory.name) / "k9s"
        executable.write_text(
            "#!/usr/bin/python3\n"
            "import json, os, signal, subprocess, sys\n"
            "config = json.loads(subprocess.check_output(['kubectl', 'config', 'view', '-o', 'json']))\n"
            "print(json.dumps({'home': os.environ['HOME'], 'config': config, 'argv': sys.argv[1:]}), flush=True)\n"
            "if os.environ.get('SESSION_TEST_WAIT'): signal.pause()\n"
        )
        executable.chmod(0o755)
        self.environment = {
            **os.environ,
            "PATH": self.directory.name + ":" + os.environ["PATH"],
            "KUBERNETES_SERVICE_HOST": "127.0.0.1",
        }
        installed = Path("/usr/local/bin/k9s-session")
        self.launcher = str(installed if installed.exists() else Path(__file__).resolve().parents[1] / "session.sh")

    def test_isolated_home_rotating_token_and_cleanup(self):
        homes = []
        for iteration in range(2):
            result = subprocess.run(
                ["sh", self.launcher], env=self.environment, capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            report = json.loads(result.stdout)
            homes.append(report["home"])
            self.assertFalse(Path(report["home"]).exists())
            user = report["config"]["users"][0]["user"]
            self.assertEqual(user["tokenFile"], "/var/run/secrets/kubernetes.io/serviceaccount/token")
            self.assertNotIn("token", user)
        self.assertNotEqual(homes[0], homes[1])

    def test_k9s_always_starts_read_only(self):
        result = subprocess.run(
            ["sh", self.launcher], env=self.environment, capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--readonly", json.loads(result.stdout)["argv"])

    def test_disconnect_stops_child_and_cleans_home(self):
        process = subprocess.Popen(
            ["sh", self.launcher], env={**self.environment, "SESSION_TEST_WAIT": "1"},
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            report = json.loads(process.stdout.readline())
            process.terminate()
            process.communicate(timeout=10)
            self.assertEqual(process.returncode, 143)
            self.assertFalse(Path(report["home"]).exists())
        finally:
            if process.poll() is None:
                process.kill()
            process.communicate(timeout=10)


if __name__ == "__main__":
    unittest.main()