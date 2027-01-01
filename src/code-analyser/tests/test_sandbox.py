import pytest

from analyser.plan import PlanEdit
from analyser.repo_tools import Sandbox
from analyser.workspace import Workspace

ALLOW = ("eks/*.tf", "eks/files/**", "eks/env/staging/vars.tfvars")


@pytest.fixture
def checkout(remote, tmp_path):
    ws = Workspace(str(remote), "sekrit-pat", root=str(tmp_path / "w"), author_name="a", author_email="a@a")
    ws.clone("master")
    yield ws
    ws.cleanup()


def sandbox(ws, **kw):
    args = dict(allow=ALLOW, deny=("eks/docs/**",), max_calls=50, deadline_seconds=60)
    args.update(kw)
    return Sandbox(ws.dir, ws.tracked_files(), **args)


def test_only_allowed_files_are_visible(checkout):
    box = sandbox(checkout)
    assert "eks/docs/README.md" not in box.files and ".pipeline/ci.yml" not in box.files
    assert box.list_files("").splitlines() == ["eks/"]
    assert "files/" in box.list_files("eks") and "docs/" not in box.list_files("eks")


def test_search_and_read(checkout):
    box = sandbox(checkout)
    hits = box.search_files("320mi")
    assert "prometheus_stack_values.yaml:6: memory: 320Mi" in hits and "prometheus_stack_values.yaml:8: memory: 320Mi" in hits
    assert "ERROR" in box.search_files("ab")
    page = box.read_file("eks/files/observability/prometheus_stack_values.yaml", 6, 8)
    assert page.splitlines() == ["6:         memory: 320Mi", "7:       limits:", "8:         memory: 320Mi", "... 4 more lines, call again with start_line=9"]
    assert "not a file you may use" in box.read_file("eks/docs/README.md")
    assert "not a file you may use" in box.read_file("../../etc/passwd")


def test_tool_budget_is_enforced(checkout):
    box = sandbox(checkout, max_calls=2)
    box.list_files()
    box.list_files()
    assert "budget exhausted" in box.list_files()


def test_time_budget_is_enforced(checkout):
    now = [0.0]
    box = sandbox(checkout, deadline_seconds=10, clock=lambda: now[0])
    now[0] = 11.0
    assert "time budget exhausted" in box.read_file("eks/addons.tf")


def test_simulate_applies_edits_without_touching_disk(checkout):
    box = sandbox(checkout)
    path = "eks/files/observability/prometheus_stack_values.yaml"
    changes, errors = box.simulate([PlanEdit(path=path, old="      limits:\n        memory: 320Mi", new="      limits:\n        memory: 512Mi")])
    assert errors == [] and len(changes) == 1 and "memory: 512Mi" in changes[0].new
    assert "320Mi" in (checkout.dir / path).read_text()


def test_simulate_rejects_ambiguous_missing_and_forbidden_edits(checkout):
    box = sandbox(checkout)
    path = "eks/files/observability/prometheus_stack_values.yaml"
    _, errors = box.simulate(
        [
            PlanEdit(path=path, old="memory: 320Mi", new="memory: 512Mi"),
            PlanEdit(path=path, old="memory: 999Mi", new="memory: 1Gi"),
            PlanEdit(path="eks/docs/README.md", old="memory: 64Mi", new="memory: 96Mi"),
        ]
    )
    assert len(errors) == 3 and "matches 2" in errors[0] and "matches 0" in errors[1] and "not a file you may use" in errors[2]


def test_write_refuses_files_outside_the_sandbox(checkout):
    from analyser.guard import FileChange

    box = sandbox(checkout)
    with pytest.raises(ValueError):
        box.write([FileChange("eks/docs/README.md", "a", "b")])


def test_workspace_commit_and_push_reach_the_remote(checkout, remote):
    checkout.create_branch("sre-agent/x")
    target = checkout.dir / "eks/env/staging/vars.tfvars"
    target.write_text('eks_cluster_version = "1.36"\n')
    changes = checkout.changes()
    assert [c.path for c in changes] == ["eks/env/staging/vars.tfvars"]
    assert changes[0].old.strip().endswith('"1.35"') and changes[0].new.strip().endswith('"1.36"')
    sha = checkout.commit("bump")
    checkout.push("sre-agent/x")
    import subprocess

    heads = subprocess.run(["git", "for-each-ref", "--format=%(refname) %(objectname)"], cwd=remote, capture_output=True, text=True).stdout
    assert f"refs/heads/sre-agent/x {sha}" in heads
    assert checkout.dir.exists()


def test_the_pat_only_travels_in_the_git_environment(checkout):
    assert "sekrit" not in checkout.repo_url
    assert checkout._env["GIT_CONFIG_KEY_0"] == "http.extraHeader" and checkout._env["GIT_CONFIG_VALUE_0"].startswith("Authorization: Basic ")
