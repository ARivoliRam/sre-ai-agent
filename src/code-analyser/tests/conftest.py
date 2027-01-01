from __future__ import annotations

import json
import subprocess
import sys
import urllib.parse
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from analyser.ado_repos import AdoRepos  # noqa: E402
from analyser.config import Settings  # noqa: E402
from analyser.recipes import RecipeBook  # noqa: E402

VALUES = """\
prometheus:
  prometheusSpec:
    resources:
      requests:
        cpu: 100m
        memory: 320Mi
      limits:
        memory: 320Mi
grafana:
  resources:
    limits:
      memory: 512Mi
"""

ADDONS = """\
locals {
  coredns = {
    resources = {
      limits = {
        memory = "256Mi"
      }
    }
  }
}
"""

TFVARS = 'eks_cluster_version = "1.35"\n'


def git(cwd: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@t", *args], cwd=cwd, capture_output=True, text=True, check=True
    )
    return done.stdout


@pytest.fixture
def remote(tmp_path) -> Path:
    """A bare repository with a master branch, standing in for Azure Repos."""
    seed = tmp_path / "seed"
    seed.mkdir()
    git(seed, "init", "-q", "-b", "master")
    files = {
        "eks/files/observability/prometheus_stack_values.yaml": VALUES,
        "eks/addons.tf": ADDONS,
        "eks/env/staging/vars.tfvars": TFVARS,
        "eks/docs/README.md": "memory: 64Mi\n",
        ".pipeline/ci.yml": "memory: 64Mi\n",
    }
    for name, body in files.items():
        (seed / name).parent.mkdir(parents=True, exist_ok=True)
        (seed / name).write_text(body)
    git(seed, "add", "-A")
    git(seed, "commit", "-q", "-m", "seed")
    bare = tmp_path / "remote.git"
    subprocess.run(["git", "clone", "-q", "--bare", str(seed), str(bare)], check=True, capture_output=True)
    return bare


class FakeAdo:
    """The few Azure DevOps Git endpoints the analyser calls, backed by a dict."""

    def __init__(self, remote: Path) -> None:
        self.remote = remote
        self.prs: dict[int, dict] = {}
        self.diffs: dict[tuple[str, str], dict] = {}
        self.blobs: dict[str, bytes] = {}
        self.threads: dict[int, list] = {}
        self.policies: dict[int, list] = {}
        self.builds: dict[int, dict] = {}
        self.timelines: dict[int, dict] = {}
        self.logs: dict[tuple[int, int], bytes] = {}
        self.comment_patch_status = 200
        self.complete_status = 200
        self.completions: list[dict] = []
        self.calls: list[tuple[str, str]] = []

    def transport(self, method, url, headers, body, timeout):
        parsed = urllib.parse.urlparse(url)
        query = urllib.parse.parse_qs(parsed.query)
        path = parsed.path
        self.calls.append((method, path))
        if path.endswith("/refs"):
            wanted = query.get("filter", [""])[0]
            names = subprocess.run(
                ["git", "for-each-ref", "--format=%(refname)", f"refs/{wanted}"], cwd=self.remote, capture_output=True, text=True
            ).stdout.split()
            return 200, {}, json.dumps({"value": [{"name": n} for n in names]}).encode()
        if path.endswith("/pullrequests") and method == "GET":
            source = query.get("searchCriteria.sourceRefName", [None])[0]
            status = query.get("searchCriteria.status", ["all"])[0]
            found = [p for p in self.prs.values() if (source is None or p["sourceRefName"] == source) and status in ("all", p["status"])]
            return 200, {}, json.dumps({"value": found}).encode()
        if path.endswith("/pullrequests") and method == "POST":
            data = json.loads(body)
            pr = {"pullRequestId": len(self.prs) + 1, "status": "active", **data}
            self.prs[pr["pullRequestId"]] = pr
            return 200, {}, json.dumps(pr).encode()
        if path.endswith("/diffs/commits"):
            key = (query["baseVersion"][0], query["targetVersion"][0])
            return (200, {}, json.dumps(self.diffs[key]).encode()) if key in self.diffs else (404, {}, b"{}")
        if "/blobs/" in path:
            blob = self.blobs.get(path.rsplit("/", 1)[1])
            return (200, {}, blob) if blob is not None else (404, {}, b"{}")
        if path.endswith("/threads") and method == "POST":
            pr_id, data = int(path.split("/")[-2]), json.loads(body)
            thread = {"id": len(self.threads.get(pr_id, [])) + 1, "status": data.get("status"), "comments": [{"id": 1, **c} for c in data["comments"]]}
            self.threads.setdefault(pr_id, []).append(thread)
            return 200, {}, json.dumps(thread).encode()
        if "/threads/" in path and "/comments/" in path and method == "PATCH":
            parts = path.split("/")
            pr_id, thread_id, comment_id = int(parts[-5]), int(parts[-3]), int(parts[-1])
            if self.comment_patch_status != 200:
                return self.comment_patch_status, {}, b"{}"
            for thread in self.threads.get(pr_id, []):
                for comment in thread["comments"]:
                    if thread["id"] == thread_id and comment["id"] == comment_id:
                        comment["content"] = json.loads(body)["content"]
                        return 200, {}, json.dumps(comment).encode()
            return 404, {}, b"{}"
        if path.endswith("/threads"):
            return 200, {}, json.dumps({"value": self.threads.get(int(path.split("/")[-2]), [])}).encode()
        if "/threads/" in path and method == "PATCH":
            parts = path.split("/")
            for thread in self.threads.get(int(parts[-3]), []):
                if thread["id"] == int(parts[-1]):
                    thread["status"] = json.loads(body)["status"]
                    return 200, {}, json.dumps(thread).encode()
            return 404, {}, b"{}"
        if "/pullrequests/" in path and method == "PATCH":
            pr = self.prs.get(int(path.rsplit("/", 1)[1]))
            if pr is None:
                return 404, {}, b"{}"
            if self.complete_status != 200:
                return self.complete_status, {}, json.dumps({"message": "TF401027: policy"}).encode()
            data = json.loads(body)
            self.completions.append(data)
            pr["status"] = data["status"]
            return 200, {}, json.dumps(pr).encode()
        if path.endswith("/_apis/policy/evaluations"):
            pr_id = int(query["artifactId"][0].rsplit("/", 1)[1])
            return 200, {}, json.dumps({"value": self.policies.get(pr_id, [])}).encode()
        if "/_apis/build/builds/" in path and path.endswith("/timeline"):
            timeline = self.timelines.get(int(path.split("/")[-2]))
            return (200, {}, json.dumps(timeline).encode()) if timeline is not None else (403, {}, b"{}")
        if "/_apis/build/builds/" in path and "/logs/" in path:
            log = self.logs.get((int(path.split("/")[-3]), int(path.rsplit("/", 1)[1])))
            return (200, {}, log) if log is not None else (404, {}, b"{}")
        if "/_apis/build/builds/" in path:
            build = self.builds.get(int(path.rsplit("/", 1)[1]))
            return (200, {}, json.dumps(build).encode()) if build is not None else (403, {}, b"{}")
        if "/pullrequests/" in path and method == "GET":
            pr = self.prs.get(int(path.rsplit("/", 1)[1]))
            return (200, {}, json.dumps(pr).encode()) if pr is not None else (404, {}, b"{}")
        return 404, {}, b"{}"


@pytest.fixture
def ado(remote) -> FakeAdo:
    return FakeAdo(remote)


@pytest.fixture
def repos(ado, remote) -> AdoRepos:
    repos = AdoRepos("org", "proj", "repo", "pat", transport=ado.transport)
    return repos


@pytest.fixture
def settings(tmp_path, remote) -> Settings:
    return Settings(
        ado_org="org",
        ado_project="proj",
        ado_repo="repo",
        ado_pat="pat",
        dry_run=False,
        workspace_root=str(tmp_path / "work"),
        recipes_path=str(ROOT / "recipes" / "default.yaml"),
    )


@pytest.fixture
def recipes(settings) -> RecipeBook:
    return RecipeBook.load(settings.recipes_path)
