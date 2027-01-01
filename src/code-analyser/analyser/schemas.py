"""Request and result shapes of the HTTP API."""
from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,80}$")
_HASH = re.compile(r"^[a-f0-9]{4,64}$")


def _clean(text: str, limit: int) -> str:
    return "".join(c if c.isprintable() or c in "\n\t" else " " for c in str(text))[:limit]


class ChangeRequest(BaseModel):
    source: Literal["incident"] = "incident"
    incident_id: str
    evidence_hash: str
    ado_id: str | None = None
    environment: str = ""
    cluster: str = ""
    namespace: str = ""
    workload: str = ""
    failure_family: str = ""
    severity: str = ""
    summary: str = ""
    affected_pods: list[str] = Field(default_factory=list)
    findings: dict[str, Any] = Field(default_factory=dict)

    @field_validator("incident_id")
    @classmethod
    def _incident_id(cls, value: str) -> str:
        if not _ID.match(value):
            raise ValueError("incident_id has unexpected characters")
        return value

    @field_validator("evidence_hash")
    @classmethod
    def _evidence_hash(cls, value: str) -> str:
        if not _HASH.match(value):
            raise ValueError("evidence_hash must be lowercase hex")
        return value

    @field_validator("ado_id")
    @classmethod
    def _ado_id(cls, value: str | None) -> str | None:
        if value in (None, ""):
            return None
        if not str(value).isdigit():
            raise ValueError("ado_id must be numeric")
        return str(value)

    def brief(self) -> str:
        """The incident as quoted data for the model: bounded, printable and free of anything that looks like a tool call."""
        findings = self.findings or {}
        lines = [
            f"environment: {_clean(self.environment, 40)}",
            f"namespace: {_clean(self.namespace, 80)}",
            f"workload: {_clean(self.workload, 120)}",
            f"failure_family: {_clean(self.failure_family, 40)}",
            f"summary: {_clean(self.summary, 400)}",
            f"affected_pods: {', '.join(_clean(p, 100) for p in self.affected_pods[:5])}",
        ]
        for key, limit in (("root_causes", 300), ("recommendations", 400), ("evidence", 300)):
            for item in list(findings.get(key) or [])[:5]:
                text = (item.get("finding") or item.get("summary") or item) if isinstance(item, dict) else item
                lines.append(f"{key}: {_clean(str(text), limit)}")
        return "\n".join(lines)


_REPOSITORY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_. \-]{0,99}$")
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/\-]{0,199}$")
_TARGET_VERSION = re.compile(r"^v?\d+\.\d+\.\d+$")


class UpdateRequest(BaseModel):
    """Raise one Terraform pin (a module, a provider or Terraform itself) in a repository of the repository map."""

    repository: str
    kind: Literal["module", "provider", "terraform"]
    name: str = ""
    to_version: str
    reason: str = ""
    allow_major: bool = False
    dry_run: bool = False
    ado_id: str | None = None
    requested_by: str = ""

    @field_validator("repository")
    @classmethod
    def _repository(cls, value: str) -> str:
        if not _REPOSITORY.match(value):
            raise ValueError("repository is not a repository name")
        return value

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        if value and not _NAME.match(value):
            raise ValueError("name has unexpected characters")
        return value

    @field_validator("to_version")
    @classmethod
    def _to_version(cls, value: str) -> str:
        if not _TARGET_VERSION.match(value.strip()):
            raise ValueError("to_version must be a full version such as 1.2.3 or v1.2.3")
        return value.strip()

    @field_validator("reason", "requested_by")
    @classmethod
    def _text(cls, value: str) -> str:
        return _clean(value, 300)

    @field_validator("ado_id")
    @classmethod
    def _ado_id(cls, value: str | None) -> str | None:
        if value in (None, ""):
            return None
        if not str(value).isdigit():
            raise ValueError("ado_id must be numeric")
        return str(value)

    @model_validator(mode="after")
    def _needs_a_name(self) -> "UpdateRequest":
        if self.kind != "terraform" and not self.name:
            raise ValueError("name is required for a module or a provider")
        return self


class UpgradeRequest(BaseModel):
    """Move one repository to a new major version of its platform (for .NET: the target framework and the packages versioned with it) in a draft pull request."""

    repository: str
    ecosystem: Literal["dotnet"] = "dotnet"
    target_framework: str
    from_framework: str = ""
    packages: list[str] = Field(default_factory=list, max_length=20)
    reason: str = ""
    dry_run: bool = False
    ado_id: str | None = None
    requested_by: str = ""

    @field_validator("repository")
    @classmethod
    def _repository(cls, value: str) -> str:
        if not _REPOSITORY.match(value):
            raise ValueError("repository is not a repository name")
        return value

    @field_validator("target_framework", "from_framework")
    @classmethod
    def _framework(cls, value: str) -> str:
        value = value.strip()
        if value and not re.match(r"^net\d{1,2}\.0$", value):
            raise ValueError("a framework looks like net11.0")
        return value

    @field_validator("target_framework")
    @classmethod
    def _target(cls, value: str) -> str:
        if not value:
            raise ValueError("target_framework is required, for example net11.0")
        return value

    @field_validator("packages")
    @classmethod
    def _packages(cls, value: list[str]) -> list[str]:
        for item in value:
            if not re.match(r"^[A-Za-z0-9_.*\-]{1,100}$", item):
                raise ValueError("a package pattern has unexpected characters")
        return value

    @field_validator("reason", "requested_by")
    @classmethod
    def _text(cls, value: str) -> str:
        return _clean(value, 300)

    @field_validator("ado_id")
    @classmethod
    def _ado_id(cls, value: str | None) -> str | None:
        if value in (None, ""):
            return None
        if not str(value).isdigit():
            raise ValueError("ado_id must be numeric")
        return str(value)
