"""A Workspace whose clone and checks run in an OpenShell sandbox.

The sandbox clones the repository with the credential its gateway injects for approved endpoints only, and runs the checks on the files of a change.
This pod receives the checkout as a tar stream and keeps everything that needs the PAT (commit, push). Required isolation fails closed. Legacy optional deployments may fall back locally.
"""
from __future__ import annotations

import base64
import io
import logging
import re
import shutil
import tarfile
from pathlib import Path
from typing import Callable, Protocol

from .checks import Check, run_checks
from .config import Settings
from .guard import FileChange
from .workspace import GitError, Workspace

LOG = logging.getLogger("code-analyser.openshell")

REMOTE_ROOT = "/tmp/analyser"
MAX_CHECKOUT_BYTES = 256 * 1024 * 1024
# The gateway rejects a request over 1 MiB, and the files for the checks travel as the stdin of one: leave room for the rest of the message.
MAX_UPLOAD_BYTES = 900 * 1024
_REMOTE_ENV = {"GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "HOME": REMOTE_ROOT, "LANG": "C.UTF-8", "TF_IN_AUTOMATION": "1", "CHECKPOINT_DISABLE": "1"}


# $ADO_PAT is the placeholder the OpenShell provider profile (sandbox/azure-devops-profile.yaml) puts in the sandbox: for a Basic header the proxy decodes
# "user:<placeholder>", resolves it and re-encodes it, only on requests to the profile's endpoint. The real PAT never enters the sandbox.
def _clone_command(github: bool) -> str:
    user, placeholder = ("x-access-token", "$GITHUB_TOKEN") if github else ("sre-agent", "$ADO_PAT")
    options = "-c http.followRedirects=false " if github else ""
    return (
        f'auth=$(printf "{user}:%s" "{placeholder}" | base64 -w0) && '
        f'exec git {options}-c core.hooksPath=/dev/null -c core.symlinks=false -c "http.extraHeader=Authorization: Basic $auth" '
        'clone --depth 1 --single-branch --no-tags --branch "$1" "$2" "$3"'
    )


class SandboxUnavailable(Exception):
    """The sandbox could not be created or did not run a command; the local checkout takes over."""


class Backend(Protocol):
    def exec(self, argv: list[str], *, cwd: str | None, env: dict, stdin: bytes | None, timeout: float) -> tuple[int, str, str]: ...

    def close(self) -> None: ...


class OpenShellBackend:
    """One sandbox per workspace, created on first use and deleted on close."""

    def __init__(self, settings: Settings, *, image: str | None = None, timeout: float | None = None) -> None:
        self._settings = settings
        self._image = settings.openshell_image if image is None else image
        self._timeout = settings.openshell_timeout_seconds if timeout is None else timeout
        self._client = None
        self._session = None
        self._ref = None

    def _start(self) -> None:
        try:
            from openshell import SandboxClient, TlsConfig
            from openshell._proto import openshell_pb2

            s = self._settings
            tls = None
            if s.openshell_tls_ca or s.openshell_tls_cert:
                tls = TlsConfig(
                    ca_path=Path(s.openshell_tls_ca) if s.openshell_tls_ca else None,
                    cert_path=Path(s.openshell_tls_cert) if s.openshell_tls_cert else None,
                    key_path=Path(s.openshell_tls_key) if s.openshell_tls_key else None,
                )
            self._client = SandboxClient(s.openshell_endpoint, tls=tls, timeout=self._timeout)
            spec = openshell_pb2.SandboxSpec(
                providers=list(s.openshell_providers),
                template=openshell_pb2.SandboxTemplate(image=self._image) if self._image else None,
            )
            ref = self._client.create(workspace=s.openshell_workspace, spec=spec, labels={"app": "code-analyser"})
            self._ref = ref
            self._client.wait_ready(ref.name, workspace=s.openshell_workspace, timeout_seconds=s.openshell_timeout_seconds)
            self._session = self._client.get_session(ref.name, workspace=s.openshell_workspace)
        except Exception as exc:
            self.close()
            raise SandboxUnavailable(f"sandbox not available: {exc}") from exc

    def exec(self, argv, *, cwd, env, stdin, timeout):
        if self._session is None:
            self._start()
        try:
            res = self._session.exec(argv, workdir=cwd, env=env, stdin=stdin, timeout_seconds=int(timeout), no_login_shell=True)
        except Exception as exc:
            raise SandboxUnavailable(f"sandbox exec failed: {exc}") from exc
        return res.exit_code, res.stdout, res.stderr

    def close(self) -> None:
        session, client, self._session, self._client = self._session, self._client, None, None
        try:
            if session is not None:
                session.delete(allow_missing=True)
            elif client is not None and self._ref is not None:
                client.delete(self._ref.name, workspace=self._settings.openshell_workspace, allow_missing=True)
        except Exception as exc:
            LOG.warning("could not delete the sandbox: %s", exc)
        if client is not None:
            try:
                client.close()
            except Exception:
                pass


def pack(root: Path, *, skip_git: bool, only: list[str] | None = None) -> bytes:
    """Regular files and directories of `root` as a tar; `only` limits it to those relative paths."""
    buf = io.BytesIO()
    wanted = None if only is None else {Path(p) for p in only}
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for path in sorted(root.rglob("*") if wanted is None else (root / p for p in sorted(wanted))):
            if not path.exists():
                continue
            rel = path.relative_to(root)
            if (skip_git and rel.parts[0] == ".git") or path.is_symlink() or not (path.is_file() or path.is_dir()):
                continue
            tar.add(path, arcname=str(rel), recursive=False)
    return buf.getvalue()


def unpack(data: bytes, dest: Path, *, reject_git=False) -> None:
    """Extract regular files and directories only: whatever the sandbox sends is untrusted."""
    dest.mkdir(parents=True, exist_ok=True)
    root, total = dest.resolve(), 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r") as tar:
        for member in tar:
            name = Path(member.name)
            if reject_git and any(part.lower() == ".git" for part in name.parts):
                raise GitError("Unexpected Git metadata in snapshot")
            target = (root / name).resolve()
            if name.is_absolute() or root != target and root not in target.parents:
                raise GitError(f"sandbox returned a path outside the checkout: {member.name}")
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isreg():
                total += member.size
                if total > MAX_CHECKOUT_BYTES:
                    raise GitError("sandbox checkout is too large")
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(tar.extractfile(member).read())
                target.chmod(member.mode & 0o755 | 0o600)
            else:
                raise GitError(f"sandbox returned an unsupported entry: {member.name}")


class SandboxedWorkspace(Workspace):
    def __init__(self, *args, backend: Backend | None = None, backend_factory: Callable[[], Backend] | None = None, required=False, github=False, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._backend = backend or (backend_factory() if backend_factory else None)
        self.isolation = "openshell"
        self.required = required
        self.github = github

    def _remote(self, argv: list[str], *, cwd: str | None = None, stdin: bytes | None = None, timeout: float | None = None) -> str:
        if self._backend is None:
            raise SandboxUnavailable("no sandbox")
        code, out, err = self._backend.exec(argv, cwd=cwd, env=_REMOTE_ENV, stdin=stdin, timeout=timeout or self._timeout)
        if code != 0:
            raise GitError(f"{argv[0]} failed in the sandbox: {(err or out).strip()[:300]}")
        return out

    def clone(self, branch: str) -> None:
        if self._backend is None:
            if self.required:
                raise GitError("OpenShell is required")
            return super().clone(branch)
        try:
            self._remote(["mkdir", "-p", REMOTE_ROOT])
            command = _clone_command(self.github)
            self._remote(["sh", "-c", command, "sh", branch, self.repo_url, f"{REMOTE_ROOT}/repo"])
            if self.github:
                # Never trust Git config, hooks or object databases returned by a sandbox.
                self.source_sha = self._remote(["git", "-C", f"{REMOTE_ROOT}/repo", "rev-parse", "HEAD"]).strip()
                if not re.fullmatch("[0-9a-f]{40}", self.source_sha):
                    raise GitError("Invalid snapshot revision")
                archive = self._remote(["sh", "-c", f"tar --exclude=.git -C {REMOTE_ROOT}/repo -cf - . | base64 -w0"])
                unpack(base64.b64decode(archive), self.dir, reject_git=True)
                self._git("init", "-q")
                self._git("add", "-f", "--", ".")
                self.commit("Isolated snapshot")
            else:
                archive = self._remote(["sh", "-c", f"tar -C {REMOTE_ROOT}/repo -cf - . | base64 -w0"])
                unpack(base64.b64decode(archive), self.dir)
        except (SandboxUnavailable, GitError, tarfile.TarError, ValueError) as exc:
            if self.required:
                raise GitError("Required OpenShell clone failed. Verify gateway, repository and provider access.") from None
            LOG.warning("sandbox clone failed, using the local checkout: %s", exc)
            self._fall_back()
            shutil.rmtree(self.dir, ignore_errors=True)
            super().clone(branch)

    def run_checks(self, changes: list[FileChange], *, terraform_bin: str) -> list[Check]:
        if self._backend is None:
            if self.required:
                raise GitError("Required OpenShell checks unavailable")
            return super().run_checks(changes, terraform_bin=terraform_bin)
        check_dir = f"{REMOTE_ROOT}/check"

        def runner(argv, cwd, env, timeout):
            return self._backend.exec(argv, cwd=check_dir, env=_REMOTE_ENV, stdin=None, timeout=timeout)

        def has(binary: str) -> bool:
            return self._backend.exec(["sh", "-c", 'command -v "$1"', "sh", binary], cwd=None, env=_REMOTE_ENV, stdin=None, timeout=30)[0] == 0

        # Only the changed Terraform files need the sandbox (terraform fmt); the YAML checks run here. Nothing else of the checkout is uploaded.
        files = [c.path for c in changes if c.new is not None and c.path.endswith((".tf", ".tfvars"))]
        if not files:
            return run_checks(self.dir, changes, terraform_bin=terraform_bin)
        try:
            payload = base64.b64encode(pack(self.dir, skip_git=True, only=files))
            if len(payload) > MAX_UPLOAD_BYTES:
                raise GitError("the changed files are too large to send to the sandbox")
            self._remote(["sh", "-c", f"rm -rf {check_dir} && mkdir -p {check_dir}"])
            self._remote(["sh", "-c", f"base64 -d | tar -xf - -C {check_dir}"], stdin=payload)
            return run_checks(self.dir, changes, terraform_bin=terraform_bin, runner=runner, which=has)
        except (SandboxUnavailable, GitError) as exc:
            if self.required:
                raise GitError("Required OpenShell checks failed") from None
            LOG.warning("sandbox checks failed, running them locally: %s", exc)
            self._fall_back()
            return super().run_checks(changes, terraform_bin=terraform_bin)

    def run_codeql(self, language: str, *, timeout: float) -> str:
        """Run CodeQL on the checkout in the sandbox and return its CSV; the sandbox needs the image with the CodeQL bundle and the clone must have happened there."""
        from .codeql_scan import SCRIPT

        if self._backend is None or self.isolation != "openshell":
            raise SandboxUnavailable("the clone did not happen in the sandbox, so CodeQL cannot run")
        return self._remote(["sh", "-c", SCRIPT, "sh", language], timeout=timeout)

    def _fall_back(self) -> None:
        self.isolation = "local"
        backend, self._backend = self._backend, None
        if backend is not None:
            backend.close()

    def cleanup(self) -> None:
        if self._backend is not None:
            self._backend.close()
        super().cleanup()
