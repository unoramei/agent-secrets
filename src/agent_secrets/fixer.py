"""Safe, automatic fixes.

v0.1 only fixes what can be fixed without guessing:
  1. removes permission rules that contain secrets from Claude Code settings files
  2. adds local-only agent files to .gitignore
Everything else is reported as a manual step.
"""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional

from .scanner import Finding

GITIGNORE_HEADER = "# agent-secrets: local AI agent files (may contain secrets)"
GITIGNORE_LINES = (
    ".claude/settings.local.json",
    "CLAUDE.local.md",
)
PERMISSION_LISTS = ("allow", "deny", "ask")


@dataclass
class Fix:
    description: str
    apply: Callable[[], None]
    covers: List[Finding] = field(default_factory=list)  # findings this fix resolves


def _git_root(path: Path) -> Optional[Path]:
    try:
        proc = subprocess.run(["git", "rev-parse", "--show-toplevel"], cwd=str(path),
                              capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    return Path(proc.stdout.strip()) if proc.returncode == 0 else None


def gitignore_fix(root: Path) -> Optional[Fix]:
    repo = _git_root(root)
    if repo is None:
        return None
    gitignore = repo / ".gitignore"
    existing = gitignore.read_text(encoding="utf-8") if gitignore.exists() else ""
    present = {line.strip().lstrip("/") for line in existing.splitlines()}
    missing = [line for line in GITIGNORE_LINES if line not in present]
    if not missing:
        return None

    def apply() -> None:
        text = existing
        if text and not text.endswith("\n"):
            text += "\n"
        block = "\n".join(([GITIGNORE_HEADER] if GITIGNORE_HEADER not in existing else []) + missing)
        gitignore.write_text(text + ("\n" if text else "") + block + "\n", encoding="utf-8")

    return Fix(f".gitignore: add {', '.join(missing)}", apply)


def permission_fixes(findings: List[Finding]) -> List[Fix]:
    by_file: Dict[Path, List[Finding]] = {}
    for f in findings:
        if f.path.name.startswith("settings") and (f.context or "").startswith("permissions."):
            by_file.setdefault(f.path, []).append(f)

    fixes: List[Fix] = []
    for path, file_findings in by_file.items():
        secrets = {f.secret for f in file_findings}
        try:
            # plain JSON only: rewriting a JSONC file would drop the user's comments
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        perms = data.get("permissions") if isinstance(data, dict) else None
        if not isinstance(perms, dict):
            continue
        removed: List[str] = []
        for name in PERMISSION_LISTS:
            rules = perms.get(name)
            if isinstance(rules, list):
                leaks = [r for r in rules if isinstance(r, str) and any(s in r for s in secrets)]
                removed += leaks
                perms[name] = [r for r in rules if r not in leaks]
        if not removed:
            continue
        display = file_findings[0].display_path
        covers = [f for f in file_findings if any(f.secret in r for r in removed)]

        def apply(path: Path = path, data: dict = data) -> None:
            path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

        fixes.append(Fix(f"{display}: remove {len(removed)} permission rule(s) containing secrets",
                         apply, covers))
    return fixes


def manual_steps(findings: List[Finding], fixes: List[Fix]) -> List[Finding]:
    """Findings that no automatic fix resolves."""
    covered = {id(f) for fx in fixes for f in fx.covers}
    return [f for f in findings if id(f) not in covered]


def plan(root: Path, findings: List[Finding]) -> List[Fix]:
    fixes = permission_fixes(findings)
    gi = gitignore_fix(root)
    if gi:
        fixes.append(gi)
    return fixes
