"""Advisories accepted while no fix exists: overlay/accepted-advisories.toml.

An entry matches one advisory id on exact package versions, and only until its
`expires` date. Callers still raise every advisory that has a fix; this only
decides whether an unfixable one holds the release.
"""
from __future__ import annotations

import datetime as dt
import re
import tomllib
from pathlib import Path

FILE = Path(__file__).resolve().parent / "accepted-advisories.toml"


def _name(n: str) -> str:
    return re.sub(r"[-_.]+", "-", n).lower()


def _entries() -> list[dict]:
    if not FILE.is_file():
        return []
    today = dt.date.today()
    return [a for a in tomllib.loads(FILE.read_text(encoding="utf-8")).get("advisory", [])
            if dt.date.fromisoformat(a["expires"]) >= today]


def find(package: str, version: str, ids) -> dict | None:
    """The entry accepting this finding, given every id it goes by, or None."""
    ids = {str(i).removeprefix("sonatype:") for i in ids if i}
    for a in _entries():
        if _name(a["package"]) == _name(package) and version in a["versions"] and a["id"] in ids:
            return a
    return None


def line(package: str, version: str, a: dict) -> str:
    return f"`{package}` {version} {a['id']} — {a['reason']} (accepted {a['accepted']}, until {a['expires']})"
