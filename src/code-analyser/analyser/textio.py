"""Read and write text without newline translation (Path.read_text only accepts `newline` from Python 3.13)."""
from __future__ import annotations

from pathlib import Path


def read_text(path: Path) -> str:
    with open(path, encoding="utf-8", newline="") as handle:
        return handle.read()


def write_text(path: Path, text: str) -> None:
    with open(path, "w", encoding="utf-8", newline="") as handle:
        handle.write(text)
