#!/usr/bin/env python3
"""Semantic version bump and release notes from Conventional Commits.

  tools/release_notes.py next-version [--bump auto|major|minor|patch|X.Y.Z] [--since TAG]
  tools/release_notes.py notes --version X.Y.Z [--since TAG] [--date YYYY-MM-DD]
  tools/release_notes.py changelog --version X.Y.Z [--since TAG] [--date YYYY-MM-DD]   # inserts the section into CHANGELOG.md

`auto` reads the commits since the last vX.Y.Z tag: a `!` after the type or a `BREAKING CHANGE:` footer is a major bump,
`feat` is minor, `fix` and `perf` are patch. Anything else (docs, chore, build, ci, test, refactor, style, other messages)
is listed in the notes but does not trigger a release by itself; pass an explicit level or version for that.
"""
from __future__ import annotations

import argparse
import datetime
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHANGELOG = ROOT / "CHANGELOG.md"
MARKER = "<!-- releases -->"
TAG_GLOB = "v[0-9]*.[0-9]*.[0-9]*"

HEADER = re.compile(r"^(?P<type>[a-zA-Z]+)(?:\((?P<scope>[^)]+)\))?(?P<bang>!)?: (?P<desc>.+)$")
BREAKING = re.compile(r"^BREAKING[ -]CHANGE: ", re.MULTILINE)
SEMVER = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")

# type -> (section title, release level it triggers)
SECTIONS = {
    "feat": ("Features", "minor"),
    "fix": ("Fixes", "patch"),
    "perf": ("Performance", "patch"),
    "refactor": ("Refactoring", None),
    "docs": ("Documentation", None),
    "build": ("Build and tooling", None),
    "ci": ("Build and tooling", None),
    "chore": ("Build and tooling", None),
    "test": ("Build and tooling", None),
    "style": ("Build and tooling", None),
}
ORDER = ["Features", "Fixes", "Performance", "Refactoring", "Documentation", "Build and tooling", "Other changes"]


@dataclass(frozen=True)
class Commit:
    sha: str
    type: str | None
    scope: str | None
    description: str
    breaking: str | None  # None, or the text of the breaking change (empty string when only `!` was used)


def parse_commit(sha: str, subject: str, body: str) -> Commit:
    breaking = None
    match = BREAKING.search(body)
    if match:
        breaking = body[match.end():].strip()
    header = HEADER.match(subject.strip())
    if not header:
        return Commit(sha, None, None, subject.strip(), breaking)
    if header["bang"] and breaking is None:
        breaking = ""
    return Commit(sha, header["type"].lower(), header["scope"], header["desc"].strip(), breaking)


def is_release_commit(commit: Commit) -> bool:
    return commit.type == "chore" and commit.scope == "release"


def level_for(commits: list[Commit]) -> str | None:
    if any(commit.breaking is not None for commit in commits):
        return "major"
    levels = {SECTIONS[commit.type][1] for commit in commits if commit.type in SECTIONS}
    for level in ("minor", "patch"):
        if level in levels:
            return level
    return None


def bump(current: str, level: str) -> str:
    major, minor, patch = (int(part) for part in SEMVER.match(current).groups())
    if level == "major":
        return f"{major + 1}.0.0"
    if level == "minor":
        return f"{major}.{minor + 1}.0"
    return f"{major}.{minor}.{patch + 1}"


def next_version(current: str, commits: list[Commit], requested: str = "auto") -> str:
    if SEMVER.match(requested):
        if tuple(map(int, requested.split("."))) <= tuple(map(int, current.split("."))):
            raise ValueError(f"{requested} is not newer than {current}")
        return requested
    if requested in ("major", "minor", "patch"):
        return bump(current, requested)
    if requested != "auto":
        raise ValueError(f"unknown bump {requested!r}")
    level = level_for(commits)
    if level is None:
        raise ValueError("no feat, fix, perf or breaking commit since the last release; pass major, minor, patch or X.Y.Z")
    return bump(current, level)


def render(version: str, date: str, commits: list[Commit], previous: str | None) -> str:
    lines = [f"## [{version}] - {date}", ""]
    if previous:
        lines += [f"Changes since {previous}.", ""]
    breaking = [commit for commit in commits if commit.breaking is not None]
    if breaking:
        lines += ["### Breaking changes", ""]
        for commit in breaking:
            lines.append(f"- {bullet(commit)}")
            for text_line in commit.breaking.splitlines():
                lines.append(f"  {text_line}".rstrip())
        lines.append("")
    grouped: dict[str, list[Commit]] = {}
    for commit in commits:
        title = SECTIONS[commit.type][0] if commit.type in SECTIONS else "Other changes"
        grouped.setdefault(title, []).append(commit)
    for title in ORDER:
        if title in grouped:
            lines += [f"### {title}", ""] + [f"- {bullet(commit)}" for commit in grouped[title]] + [""]
    return "\n".join(lines).rstrip() + "\n"


def bullet(commit: Commit) -> str:
    scope = f"**{commit.scope}:** " if commit.scope else ""
    return f"{scope}{commit.description} ({commit.sha[:7]})"


def insert_section(changelog: str, section: str) -> str:
    if MARKER not in changelog:
        raise ValueError(f"CHANGELOG.md has no {MARKER} marker")
    head, tail = changelog.split(MARKER, 1)
    return f"{head}{MARKER}\n\n{section.rstrip()}\n{tail}"


def git(*args: str) -> str:
    return subprocess.run(["git", "-C", str(ROOT), *args], check=True, capture_output=True, text=True).stdout


def last_tag() -> str | None:
    try:
        return git("describe", "--tags", "--abbrev=0", "--match", TAG_GLOB).strip() or None
    except subprocess.CalledProcessError:
        return None


def commits_since(tag: str | None) -> list[Commit]:
    revision = f"{tag}..HEAD" if tag else "HEAD"
    raw = git("log", "--no-merges", "--format=%H%x1f%s%x1f%b%x1e", revision)
    commits = []
    for record in raw.split("\x1e"):
        record = record.strip("\n")
        if not record:
            continue
        sha, subject, body = (record.split("\x1f") + ["", ""])[:3]
        commit = parse_commit(sha, subject, body)
        if not is_release_commit(commit):
            commits.append(commit)
    return commits


def current_version(tag: str | None) -> str:
    return tag[1:] if tag else (ROOT / "VERSION").read_text().strip()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("next-version", "notes", "changelog"):
        command = sub.add_parser(name)
        command.add_argument("--since", help="tag to start from (default: the last vX.Y.Z tag)")
        if name == "next-version":
            command.add_argument("--bump", default="auto")
        else:
            command.add_argument("--version", required=True)
            command.add_argument("--date", default=datetime.date.today().isoformat())
    args = parser.parse_args(argv)

    since = args.since or last_tag()
    commits = commits_since(since)
    try:
        if args.command == "next-version":
            print(next_version(current_version(since), commits, args.bump))
            return 0
        section = render(args.version, args.date, commits, since)
        if args.command == "notes":
            sys.stdout.write(section)
        else:
            CHANGELOG.write_text(insert_section(CHANGELOG.read_text(), section))
            print(f"CHANGELOG.md: added {args.version}")
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
