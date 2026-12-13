"""Safe, automatic fixes.

Only what can be fixed without guessing:
  1. removes permission rules that contain secrets from Claude Code settings files
  2. replaces secrets in MCP server `env` / `headers` with `${VAR}` references,
     for clients known to expand them (ENV_REFERENCE)
  3. adds local-only agent files to .gitignore
Everything else is reported as a manual step.
"""

from __future__ import annotations

import json
import re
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

# MCP config files whose client expands environment variables, and the syntax it reads.
# Claude Code: `${VAR}` in a server's command, args, env, url and headers (code.claude.com/docs/en/mcp).
# shortcut: Cursor's `.cursor/mcp.json` is left out: its docs could not be checked, add it once they are.
ENV_REFERENCE = {".mcp.json": "${{{}}}"}
MCP_SECTIONS = ("env", "headers")


@dataclass
class Fix:
    description: str
    apply: Callable[[], None]
    covers: List[Finding] = field(default_factory=list)  # findings this fix resolves
    details: List[str] = field(default_factory=list)     # printed under the description, never a secret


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


def _var_name(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "_", text).strip("_").upper()


def _indent(text: str) -> int:
    m = re.search(r'\n( +)"', text)
    return len(m.group(1)) if m else 2


def mcp_env_fixes(findings: List[Finding]) -> List[Fix]:
    by_file: Dict[Path, Dict[str, List[Finding]]] = {}
    for f in findings:
        if f.path.name in ENV_REFERENCE and f.context:
            by_file.setdefault(f.path, {}).setdefault(f.context, []).append(f)

    fixes: List[Fix] = []
    for path, by_context in by_file.items():
        try:
            text = path.read_text(encoding="utf-8")
            data = json.loads(text)  # plain JSON only: rewriting JSONC would drop the user's comments
        except (OSError, ValueError):
            continue
        servers = data.get("mcpServers") if isinstance(data, dict) else None
        if not isinstance(servers, dict):
            continue
        reference = ENV_REFERENCE[path.name]
        names: Dict[str, str] = {}  # variable name -> the secret it stands for
        changes: List[str] = []
        covers: List[Finding] = []
        for server, conf in servers.items():
            for section in MCP_SECTIONS:
                values = conf.get(section) if isinstance(conf, dict) else None
                if not isinstance(values, dict):
                    continue
                for key, value in values.items():
                    found = by_context.get(f"mcpServers.{server}.{section}.{key}", [])
                    if not isinstance(value, str) or len({f.secret for f in found}) != 1:
                        continue  # nothing found, or two secrets in one value: leave it to the user
                    secret = found[0].secret
                    # an env key is the variable the server reads; a header gets the server's name in front
                    var = key if section == "env" and re.fullmatch(r"[A-Za-z_]\w*", key) else _var_name(f"{server}_{key}")
                    if names.get(var, secret) != secret:
                        var = _var_name(f"{server}_{key}")
                    if names.get(var, secret) != secret:
                        continue
                    names[var] = secret
                    values[key] = value.replace(secret, reference.format(var))
                    changes.append(f"mcpServers.{server}.{section}.{key}: {found[0].redacted} -> {json.dumps(values[key])}")
                    covers += found
        if not changes:
            continue
        display = covers[0].display_path

        def apply(path: Path = path, data: dict = data, indent: int = _indent(text)) -> None:
            path.write_text(json.dumps(data, indent=indent, ensure_ascii=False) + "\n", encoding="utf-8")

        details = changes + ["Put each value in your shell or secret manager, --apply takes it "
                             "out of the file:"] + [f"export {var}=..." for var in names]
        fixes.append(Fix(f"{display}: replace {len(changes)} hard-coded secret(s) with ${{VAR}} references",
                         apply, covers, details))
    return fixes


def manual_steps(findings: List[Finding], fixes: List[Fix]) -> List[Finding]:
    """Findings that no automatic fix resolves."""
    covered = {id(f) for fx in fixes for f in fx.covers}
    return [f for f in findings if id(f) not in covered]


def plan(root: Path, findings: List[Finding]) -> List[Fix]:
    fixes = permission_fixes(findings) + mcp_env_fixes(findings)
    gi = gitignore_fix(root)
    if gi:
        fixes.append(gi)
    return fixes
