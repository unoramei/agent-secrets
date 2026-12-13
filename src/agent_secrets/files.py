"""Finding AI agent configuration files."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import List

# Single source of truth for "is this an AI agent file?".
# The exact same string is used in .pre-commit-hooks.yaml (a test keeps them in sync).
AGENT_FILE_PATTERN = (
    r"(^|/)\.(claude|cursor|codex|gemini|windsurf|continue|roo|kiro|opencode|amazonq|clinerules|jamoa)/"
    r"|(^|/)(AGENTS\.md|CLAUDE(\.local)?\.md|GEMINI\.md|\.mcp\.json|mcp\.json|claude_desktop_config\.json"
    r"|opencode\.jsonc?|\.cursorrules|\.windsurfrules|\.clinerules|\.aider\.conf\.ya?ml)$"
    r"|(^|/)\.vscode/mcp\.json$|(^|/)\.zed/settings\.json$|(^|/)\.github/copilot-instructions\.md$"
)
AGENT_FILE_RE = re.compile(AGENT_FILE_PATTERN)
# A Claude Code worktree is a full checkout of the repo: match files relative to its root,
# or every source file in it would count as living under .claude/.
WORKTREE_PREFIX_RE = re.compile(r"^(?:.*/)?\.claude/worktrees/[^/]+/")

SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache",
    ".pytest_cache", ".ruff_cache", "dist", "build", ".next", "target", ".idea",
}

MAX_FILE_BYTES = 1_000_000


def is_agent_file(path: str) -> bool:
    """``path`` as the user named it (not resolved); separators may be OS-native."""
    return bool(AGENT_FILE_RE.search(WORKTREE_PREFIX_RE.sub("", path.replace(os.sep, "/"))))


def discover(root: Path) -> List[Path]:
    """All agent files under ``root``, sorted, skipping vendored/build dirs."""
    found: List[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            path = Path(dirpath) / name
            # Keep ``root`` in the path so `scan .claude` matches. Not resolved on purpose:
            # a repo living under e.g. ~/.cursor/ would turn every file into an agent file.
            # shortcut: `cd .claude && agent-secrets .` still finds nothing, resolve if users hit it
            if is_agent_file(path.as_posix()):
                found.append(path)
    return found


def global_files(home: Path, include_transcripts: bool = False) -> List[Path]:
    """User-level agent config that exists under ``home``.

    Claude Desktop's folder differs per OS. All three are tried instead of asking which OS
    this is: only one exists, and a home directory synced between machines still works.
    """
    config_dirs = [
        home / "Library" / "Application Support",  # macOS
        home / "AppData" / "Roaming",              # Windows
        home / ".config",                          # Linux
    ]
    config_dirs += [Path(os.environ[v]) for v in ("APPDATA", "XDG_CONFIG_HOME") if os.environ.get(v)]
    candidates = [
        home / ".claude" / "settings.json",
        home / ".claude.json",  # Claude Code: MCP servers, per-project state
        home / ".cursor" / "mcp.json",
        home / ".codex" / "config.toml",
        *(d / "Claude" / "claude_desktop_config.json" for d in config_dirs),
    ]
    if include_transcripts:
        candidates.append(home / ".claude" / "projects")  # session transcripts: large, off by default
    return [p for p in candidates if p.exists()]


def read_text(path: Path) -> str:
    """Read a text file; return '' for binary, oversized or unreadable files."""
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return ""
        data = path.read_bytes()
    except OSError:
        return ""
    return decode_text(data)


def decode_text(data: bytes) -> str:
    """'' for binary or oversized content, else the text."""
    if len(data) > MAX_FILE_BYTES or b"\x00" in data[:8192]:
        return ""
    return data.decode("utf-8", errors="replace")
