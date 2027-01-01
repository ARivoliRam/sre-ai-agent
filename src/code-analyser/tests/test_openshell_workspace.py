import base64
import subprocess

from analyser.guard import FileChange
from analyser.openshell_workspace import SandboxedWorkspace, SandboxUnavailable, pack, unpack
from conftest import git


class LocalBackend:
    """Runs sandbox commands on this machine, standing in for the gateway."""

    def __init__(self, fail=False):
        self.fail, self.calls, self.closed = fail, [], False

    def exec(self, argv, *, cwd, env, stdin, timeout):
        if self.fail:
            raise SandboxUnavailable("down")
        self.calls.append(argv)
        done = subprocess.run(argv, cwd=cwd, input=stdin, capture_output=True, timeout=timeout)
        return done.returncode, done.stdout.decode(), done.stderr.decode()

    def close(self):
        self.closed = True


def _ws(tmp_path, remote, backend):
    return SandboxedWorkspace(str(remote), "pat", root=str(tmp_path / "w"), author_name="a", author_email="a@a", backend=backend)


def test_clone_comes_back_from_the_sandbox(tmp_path, remote, monkeypatch):
    import analyser.openshell_workspace as m

    monkeypatch.setattr(m, "REMOTE_ROOT", str(tmp_path / "remote"))
    backend = LocalBackend()
    with _ws(tmp_path, remote, backend) as ws:
        ws.clone("master")
        assert ws.tracked_files()
        assert any(a[0] == "sh" and any(" clone " in part for part in a) for a in backend.calls)
    assert backend.closed


def test_sandbox_failure_falls_back_to_local_checkout(tmp_path, remote):
    backend = LocalBackend(fail=True)
    with _ws(tmp_path, remote, backend) as ws:
        ws.clone("master")
        assert ws.tracked_files() and ws.isolation == "local"
        checks = ws.run_checks([FileChange("a.yaml", "a: 1\n", "a: 2\n")], terraform_bin="x")
        assert checks[0].status == "passed"
    assert backend.closed


def test_unpack_rejects_paths_outside_the_checkout(tmp_path):
    import io
    import tarfile

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        info = tarfile.TarInfo("../evil")
        info.size = 1
        tar.addfile(info, io.BytesIO(b"x"))
    try:
        unpack(buf.getvalue(), tmp_path / "d")
    except Exception as exc:
        assert "outside" in str(exc)
    else:
        raise AssertionError("accepted")


def test_pack_unpack_roundtrip_skips_git_and_symlinks(tmp_path):
    src = tmp_path / "s"
    (src / ".git").mkdir(parents=True)
    (src / ".git" / "x").write_text("g")
    (src / "d").mkdir()
    (src / "d" / "f.tf").write_text("a")
    (src / "link").symlink_to("d")
    unpack(pack(src, skip_git=True), tmp_path / "o")
    assert sorted(p.name for p in (tmp_path / "o").rglob("*")) == ["d", "f.tf"]


def test_only_the_changed_files_go_to_the_sandbox(tmp_path):
    src = tmp_path / "s"
    (src / "eks").mkdir(parents=True)
    (src / "eks" / "a.tf").write_text("a")
    (src / "eks" / "big.tf").write_text("x" * 1000)
    (src / "other.txt").write_text("o")
    unpack(pack(src, skip_git=True, only=["eks/a.tf", "missing.tf"]), tmp_path / "o")
    assert sorted(str(p.relative_to(tmp_path / "o")) for p in (tmp_path / "o").rglob("*") if p.is_file()) == ["eks/a.tf"]


def test_checks_without_terraform_files_do_not_touch_the_sandbox(tmp_path, remote):
    backend = LocalBackend()
    with _ws(tmp_path, remote, backend) as ws:
        ws.dir.mkdir(parents=True)
        checks = ws.run_checks([FileChange("v.yaml", "a: 1\n", "a: 2\n")], terraform_bin="x")
        assert checks[0].status == "passed" and backend.calls == []


def test_codeql_runs_in_the_sandbox_with_the_language_as_an_argument_not_in_the_script(tmp_path, remote, monkeypatch):
    import analyser.openshell_workspace as m

    monkeypatch.setattr(m, "REMOTE_ROOT", str(tmp_path / "remote"))
    seen = []

    class Backend(LocalBackend):
        def exec(self, argv, **kw):
            if argv[:2] == ["sh", "-c"] and "codeql database create" in argv[2]:
                seen.append(argv)
                return 0, '"cs/x","d","error","m","/a.cs",1,1,1,2\\n', ""
            return super().exec(argv, **kw)

    with _ws(tmp_path, remote, Backend()) as ws:
        ws.clone("master")
        assert ws.run_codeql("csharp", timeout=60).startswith('"cs/x"')
    [argv] = seen
    assert argv[-1] == "csharp" and "csharp" not in argv[2] and "--build-mode=none" in argv[2]  # the language is "$1", never spliced into the script


def test_codeql_needs_the_clone_to_have_happened_in_the_sandbox(tmp_path, remote):
    with _ws(tmp_path, remote, LocalBackend(fail=True)) as ws:
        ws.clone("master")  # falls back to the local checkout
        try:
            ws.run_codeql("csharp", timeout=60)
        except SandboxUnavailable as exc:
            assert "cannot run" in str(exc)
        else:
            raise AssertionError("CodeQL must not run without the sandbox")
