"""CodeQL results of a repository, run in the OpenShell sandbox (an image that carries the CodeQL bundle and its query packs, so nothing is downloaded).

The sandbox clones the repository, creates the database without a build (`--build-mode=none`, so the packages are not restored and some flows are
not seen) and runs the security-extended suite. This module turns the CSV the sandbox returns into a summary: the findings are data from a scan of
the repository, never instructions.
"""
from __future__ import annotations

import csv
import io
from collections import Counter

LANGUAGES = ("csharp", "javascript", "python", "java", "go")
MAX_FINDINGS = 30
MAX_RULES = 15
_SEVERITY = {"error": "high", "warning": "medium", "recommendation": "low", "note": "low"}
_ORDER = {"high": 0, "medium": 1, "low": 2}

# Runs in the sandbox, in the checkout the clone left at /tmp/analyser/repo. Exit 3: the database could not be created; 4: the analysis failed.
SCRIPT = (
    "set -u; cd /tmp/analyser || exit 2; "
    'codeql database create db --language="$1" --build-mode=none --source-root=repo --overwrite >create.log 2>&1 || { tail -c 1500 create.log; exit 3; }; '
    'codeql database analyze db --format=csv --output=results.csv --threads=0 "codeql/$1-queries:codeql-suites/$1-security-extended.qls" >analyze.log 2>&1 || { tail -c 1500 analyze.log; exit 4; }; '
    "head -c 600000 results.csv"
)


def parse(text: str, *, within: tuple[str, ...] = (), matches=None) -> dict:
    """The summary of a CodeQL CSV: counts per severity and rule and the first findings. `within` (path globs) narrows it to the scope of the repository."""
    rows = []
    for record in csv.reader(io.StringIO(text)):
        if len(record) < 9:
            continue
        name, _description, level, message, path, line = record[0], record[1], record[2], record[3], record[4].lstrip("/"), record[5]
        if within and matches is not None and not matches(path, within):
            continue
        rows.append({"rule": name[:120], "severity": _SEVERITY.get(level.lower(), "low"), "path": path[:300], "line": int(line) if line.isdigit() else None, "message": message[:240]})
    rows.sort(key=lambda r: (_ORDER[r["severity"]], r["path"], r["line"] or 0))
    rules = Counter((r["rule"], r["severity"]) for r in rows)
    return {
        "findings": len(rows),
        "counts": {level: sum(1 for r in rows if r["severity"] == level) for level in _ORDER},
        "rules": [{"rule": rule, "severity": severity, "count": count} for (rule, severity), count in sorted(rules.items(), key=lambda kv: (_ORDER[kv[0][1]], -kv[1]))[:MAX_RULES]],
        "top": rows[:MAX_FINDINGS],
        **({"truncated": True} if len(rows) > MAX_FINDINGS else {}),
    }
