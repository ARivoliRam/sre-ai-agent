"""A throwaway git checkout of the target repository. Credentials reach git only through its environment, never a URL or argv."""
from __future__ import annotations

import base64
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Callable

from .guard import FileChange
from .textio import read_text

# (argv, cwd, env, timeout) -> (returncode, stdout, stderr)
Runner = Callable[[list[str], "str | None", dict, float], "tuple[int, str, str]"]


class GitError(Exception):
    def __init__(self, message: str, *, retriable: bool = True) -> None:
        super().__init__(message)
        self.retriable = retriable


def subprocess_runner(argv: list[str], cwd: str | None, env: dict, timeout: float) -> tuple[int, str, str]:
    try:
        done = subprocess.run(argv, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired as exc:
        raise GitError(f"{argv[1] if len(argv) > 1 else argv[0]} timed out after {timeout:.0f}s") from exc
    return done.returncode, done.stdout, done.stderr


class Workspace:
    def __init__(
        self,
        repo_url: str,
        pat: str,
        *,
        root: str,
        author_name: str,
        author_email: str,
        runner: Runner = subprocess_runner,
        timeout: float = 120.0,
    ) -> None:
        self.repo_url, self._runner, self._timeout = repo_url, runner, timeout
        self._author = (author_name, author_email)
        Path(root).mkdir(parents=True, exist_ok=True)
        self._tmp = Path(tempfile.mkdtemp(prefix="checkout-", dir=root))
        self.dir = self._tmp / "repo"
        header = "Authorization: Basic " + base64.b64encode(f":{pat}".encode()).decode()
        self._env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self._tmp),
            "LANG": "C.UTF-8",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "http.extraHeader",
            "GIT_CONFIG_VALUE_0": header,
        }
        for passthrough in ("SSL_CERT_FILE", "GIT_SSL_CAINFO", "HTTPS_PROXY", "NO_PROXY"):
            if os.environ.get(passthrough):
                self._env[passthrough] = os.environ[passthrough]

    def __enter__(self) -> "Workspace":
        return self

    def __exit__(self, *exc) -> None:
        self.cleanup()

    def cleanup(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)

    # ------------------------------------------------------------------ plumbing
    def _git(self, *args: str, cwd: bool = True) -> str:
        argv = ["git", "-c", "core.hooksPath=/dev/null", "-c", "core.autocrlf=false", "-c", "core.symlinks=false", *args]
        code, out, err = self._runner(argv, str(self.dir) if cwd else None, self._env, self._timeout)
        if code != 0:
            raise GitError(f"git {args[0]} failed: {err.strip()[:300] or out.strip()[:300]}")
        return out

    # ---------------------------------------------------------------- operations
    def clone(self, branch: str) -> None:
        self._git("clone", "--depth", "1", "--single-branch", "--no-tags", "--branch", branch, self.repo_url, str(self.dir), cwd=False)

    def run_checks(self, changes: list[FileChange], *, terraform_bin: str) -> list:
        from .checks import run_checks

        return run_checks(self.dir, changes, terraform_bin=terraform_bin)

    def create_branch(self, name: str) -> None:
        self._git("checkout", "-b", name)

    def tracked_files(self) -> list[str]:
        return [p for p in self._git("ls-files", "-z").split("\0") if p]

    def changes(self) -> list[FileChange]:
        out: list[FileChange] = []
        for entry in self._git("status", "--porcelain=v1", "-z", "--untracked-files=all").split("\0"):
            if not entry:
                continue
            path = entry[3:]
            try:
                old = self._git("show", f"HEAD:{path}")
            except GitError:
                old = None
            target = self.dir / path
            try:
                new = read_text(target) if target.is_file() else None
            except UnicodeDecodeError:
                new = None
            out.append(FileChange(path, old, new))
        return out

    def commit(self, message: str) -> str:
        self._git("add", "--", ".")
        name, email = self._author
        self._git("-c", f"user.name={name}", "-c", f"user.email={email}", "commit", "-q", "-m", message)
        return self._git("rev-parse", "HEAD").strip()

    def push(self, branch: str) -> None:
        self._git("push", "origin", f"HEAD:refs/heads/{branch}")

    # ------------------------------------------------------- merging the target branch into a pull request branch
    def clone_history(self, branch: str) -> None:
        """One branch with its whole history: a merge needs the common ancestor, which the depth-1 clone does not have."""
        self._git("clone", "--single-branch", "--no-tags", "--branch", branch, self.repo_url, str(self.dir), cwd=False)

    def fetch_branch(self, branch: str) -> str:
        """Fetch a branch as `origin/<branch>`; returns the commit it points at."""
        self._git("fetch", "--no-tags", "origin", f"+refs/heads/{branch}:refs/remotes/origin/{branch}")
        return self._git("rev-parse", f"origin/{branch}").strip()

    def head(self) -> str:
        return self._git("rev-parse", "HEAD").strip()

    def merge(self, ref: str) -> list[tuple[str, str]]:
        """Merge `ref` into the checked-out branch without committing; returns (status, path) of what conflicts, empty when it merged cleanly."""
        name, email = self._author
        argv = [
            "git", "-c", "core.hooksPath=/dev/null", "-c", "core.autocrlf=false", "-c", "core.symlinks=false", "-c", "merge.conflictstyle=merge",
            "-c", f"user.name={name}", "-c", f"user.email={email}", "merge", "--no-commit", "--no-ff", ref,
        ]
        code, out, err = self._runner(argv, str(self.dir), self._env, self._timeout)
        if code == 0:
            return []
        conflicts = self.unmerged()
        if not conflicts:
            raise GitError(f"git merge failed: {err.strip()[:300] or out.strip()[:300]}")
        return conflicts

    def unmerged(self) -> list[tuple[str, str]]:
        """(two-letter status, path) of the files a merge left unresolved: UU and AA have conflict markers, the others (a delete on one side) need a person."""
        fields = self._git("status", "--porcelain=v1", "-z").split("\0")
        found, i = [], 0
        while i < len(fields):
            entry = fields[i]
            i += 1
            if len(entry) < 4:
                continue
            code, path = entry[:2], entry[3:]
            if code[0] in "RC":  # a rename or copy carries its source path as the next field
                i += 1
            if code in ("DD", "AU", "UD", "UA", "DU", "AA", "UU"):
                found.append((code, path))
        return found

    def show(self, rev: str, path: str) -> str | None:
        """The text of a file at a revision; None when it does not exist there."""
        try:
            return self._git("show", f"{rev}:{path}")
        except GitError:
            return None
