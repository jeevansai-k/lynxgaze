"""Lynx Gaze is Apache-2.0. GPL tools may only be run as separate programs.

This test fails if any module imports a GPL-licensed tool, or if one becomes a
Python dependency of the project.
"""

from __future__ import annotations

import ast
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
# Upstream tools under GPL (see THIRD_PARTY_NOTICES.md). Import names and
# distribution names, lower-cased.
GPL_MODULES = {"holehe", "theharvester", "recon", "reconng", "recon_ng", "phoneinfoga"}
GPL_DISTRIBUTIONS = {"holehe", "theharvester", "recon-ng", "phoneinfoga"}


def _imported_modules(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0].lower() for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            names.add(node.module.split(".")[0].lower())
    return names


def test_source_never_imports_gpl_tools() -> None:
    offenders = {
        str(p.relative_to(ROOT)): sorted(_imported_modules(p) & GPL_MODULES)
        for p in (ROOT / "src").rglob("*.py")
        if _imported_modules(p) & GPL_MODULES
    }
    assert offenders == {}


def test_gpl_tools_are_not_python_dependencies() -> None:
    lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    names = {pkg["name"].lower() for pkg in lock.get("package", [])}
    assert names & GPL_DISTRIBUTIONS == set()
