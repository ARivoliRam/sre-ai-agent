"""Deterministic checks on the real change in the checkout, beyond the guard: do the files still parse and format."""
from __future__ import annotations

import os
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import xml.etree.ElementTree as ET

import yaml

from .guard import FileChange
from .workspace import GitError, subprocess_runner


@dataclass(frozen=True)
class Check:
    name: str
    status: str  # passed | failed | skipped
    detail: str = ""

    def as_dict(self) -> dict:
        return {"name": self.name, "status": self.status, "detail": self.detail}


def _yaml_ok(text: str | None) -> bool:
    try:
        list(yaml.safe_load_all(text or ""))
        return True
    except yaml.YAMLError:
        return False


def _xml_check(change: FileChange) -> Check:
    """A project file must stay well-formed XML; a file that declares a DTD or entities is not parsed at all."""
    name = f"xml {change.path}"
    if "<!DOCTYPE" in (change.new or "") or "<!ENTITY" in (change.new or ""):
        return Check(name, "skipped", "the file declares a DTD, so it is not parsed")
    try:
        ET.fromstring((change.new or "").lstrip("\ufeff").encode("utf-8"))
    except ET.ParseError as exc:
        return Check(name, "failed", f"no longer well-formed XML ({str(exc)[:80]})")
    return Check(name, "passed")


def run_checks(
    workdir: Path,
    changes: list[FileChange],
    *,
    terraform_bin: str,
    runner: Callable = subprocess_runner,
    which: Callable[[str], object] = shutil.which,
) -> list[Check]:
    checks: list[Check] = []
    for change in changes:
        if change.path.endswith((".yaml", ".yml")):
            if not _yaml_ok(change.old):
                checks.append(Check(f"yaml {change.path}", "skipped", "the file did not parse before the change either"))
            else:
                ok = _yaml_ok(change.new)
                checks.append(Check(f"yaml {change.path}", "passed" if ok else "failed", "" if ok else "no longer parses as YAML"))
        if change.path.endswith((".csproj", ".fsproj", ".vbproj", ".props", ".targets")):
            checks.append(_xml_check(change))
    tf_files = [c.path for c in changes if c.path.endswith((".tf", ".tfvars"))]
    if tf_files:
        if not which(terraform_bin):
            checks.append(Check("terraform fmt", "skipped", f"{terraform_bin} is not installed"))
        else:
            env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/tmp", "TF_IN_AUTOMATION": "1", "CHECKPOINT_DISABLE": "1"}
            try:
                code, out, err = runner([terraform_bin, "fmt", "-check", "-no-color", *tf_files], str(workdir), env, 60.0)
            except GitError as exc:
                checks.append(Check("terraform fmt", "failed", str(exc)[:300]))
            else:
                detail = "" if code == 0 else (out.strip() or err.strip())[:300] or f"exit {code}"
                checks.append(Check("terraform fmt", "passed" if code == 0 else "failed", detail))
    return checks
