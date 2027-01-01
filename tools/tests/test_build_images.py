"""Exercise the build CLI without a registry, daemon or cloud account."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "build-images.sh"


class BuildImages(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.log = self.root / "calls"
        self.env = dict(os.environ, PATH=f"{self.root}:/usr/bin:/bin",
                        DOCKER="docker", LOG=str(self.log), AWS_REGION="us-east-1")
        for name in ("docker", "git", "aws"):
            path = self.root / name
            path.write_text(r"""#!/bin/bash
case "${0##*/}" in
git)
  [[ -n "$WITH_GIT" ]] || exit 128
  if [[ "$3" == rev-parse ]]; then echo abc123; fi
  exit 0 ;;
aws)
  echo "aws $*" >> "$LOG"
  case "$2" in
    get-caller-identity) echo 111111111111 ;;
    get-login-password) echo dummy ;;
    describe-images) exit 1 ;;
  esac ;;
docker)
  echo "docker $*" >> "$LOG"
  case "$1 $2" in
    "save "*) echo archive ;;
    "exec -i") grep -q archive ;;
    "login "*) cat >/dev/null ;;
    "push "*) exit "${PUSH_RESULT:-0}" ;;
  esac ;;
esac
""")
            path.chmod(0o700)

    def invoke(self, *args, success=True, **env):
        result = subprocess.run(["bash", str(SCRIPT), *args], cwd=self.root,
                                env={**self.env, **env}, capture_output=True, text=True)
        self.assertEqual(result.returncode == 0, success, result.stderr + result.stdout)
        return self.log.read_text() if self.log.exists() else ""

    def test_analyser_sandbox_uses_its_own_image(self):
        calls = self.invoke("--local", "code-analyser-sandbox")
        self.assertIn("/code-analyser/sandbox/Dockerfile", calls)
        self.assertIn("localhost:8082/docker-local/code-analyser-sandbox:dev", calls)
        self.assertNotIn("docker push", calls)

    def test_local_build_only(self):
        calls = self.invoke("--local")
        self.assertEqual(calls.count("docker build "), 2)
        for component in ("k8sengine", "incident-engine"):
            self.assertIn(f"-t localhost:8082/docker-local/{component}:dev ", calls)
        for forbidden in ("aws ", "docker push", "docker exec"):
            self.assertNotIn(forbidden, calls)

    def test_jfrog_push_and_import(self):
        calls = self.invoke("--local", "--registry", "registry.example/team/", "-v", "test",
                            "--push", "--load-kind", "strands-agent", KIND_NODES="worker1 worker2")
        image = "registry.example/team/strands-sre-agent:test"
        self.assertIn("--build-arg LOCAL_LLM_BASE_URL=http://host.docker.internal:1234/v1", calls)
        self.assertIn(f"docker push {image}", calls)
        self.assertEqual(calls.count(f"docker save {image}"), 2)
        for node in ("worker1", "worker2"):
            self.assertIn(f"exec -i {node} ctr -n k8s.io images import -", calls)
        self.assertNotIn("aws ", calls)

    def test_failed_push_stops_import(self):
        calls = self.invoke("--local", "--push", "--load-kind", success=False, PUSH_RESULT="1")
        self.assertIn("docker push localhost:8082/docker-local/k8sengine:dev", calls)
        self.assertNotIn("docker save", calls)

    def test_reject_bad_options_before_build(self):
        for args in (("--local", "--release"), ("--load-kind",),
                     ("--local", "--registry", "https://bad/repo"),
                     ("--local", "--push", "incident-engine", "unknown")):
            self.assertEqual(self.invoke(*args, success=False), "")

    def test_ecr_release(self):
        calls = self.invoke("--release", "--push", "incident-engine", WITH_GIT="yes")
        self.assertIn("aws ecr describe-images", calls)
        self.assertIn("docker push 111111111111.dkr.ecr.us-east-1.amazonaws.com/incident-engine:", calls)
