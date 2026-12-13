"""Scanning agent files for secrets."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Set, Tuple

from .files import decode_text, discover, is_agent_file, read_text
from .rules import (
    KEY_VALUE_RULE,
    Rule,
    find_secrets,
    is_secret_key,
    literal_secret_value,
)

try:  # Python 3.11+
    import tomllib  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - depends on Python version
    tomllib = None  # type: ignore[assignment]

IGNORE_FILE = ".agent-secrets-ignore"


@dataclass
class Finding:
    path: Path              # absolute path
    display_path: str       # path as shown to the user
    line: int
    rule_id: str
    description: str
    secret: str = field(repr=False)
    context: Optional[str] = None   # e.g. "permissions.allow[3]"
    tracked: Optional[bool] = None  # tracked by git? None = unknown
    commit: Optional[str] = None    # `scan --history`: the commit that added it

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.secret)

    @property
    def redacted(self) -> str:
        return redact(self.secret)

    @property
    def hint(self) -> str:
        return hint_for(self)

    def to_dict(self) -> dict:
        """JSON-safe representation. Never contains the secret itself."""
        return {
            "path": self.display_path,
            "line": self.line,
            "rule": self.rule_id,
            "description": self.description,
            "context": self.context,
            "redacted": self.redacted,
            "fingerprint": self.fingerprint,
            "tracked_by_git": self.tracked,
            "commit": self.commit,
            "hint": self.hint,
        }


def fingerprint(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()[:16]


def redact(secret: str) -> str:
    """Show only enough to recognise the secret type, never enough to use it."""
    if secret.startswith("-----BEGIN"):
        return "-----BEGIN … PRIVATE KEY-----"
    keep = min(6, len(secret) // 4)
    return f"{secret[:keep]}… ({len(secret)} chars)"


def hint_for(f: Finding) -> str:
    name = f.path.name
    ctx = f.context or ""
    if name.startswith("settings") and ctx.startswith("permissions."):
        tip = ("Saved by an 'always allow' approval. Remove this rule "
               "(`agent-secrets fix`) and pass the secret via an environment variable.")
    elif ".env." in f".{ctx}." or ".headers." in f".{ctx}.":
        tip = ('Hard-coded credential in an MCP config. Reference an env variable instead, e.g. "${MY_TOKEN}" '
               "(`agent-secrets fix` does this for .mcp.json).")
    elif name.endswith(".md") or name.startswith("."):
        tip = "Agent instruction files are read by agents and often committed. Never put credentials in them."
    else:
        tip = "Move this secret to an environment variable or a secret manager."
    if f.commit:
        tip = (f"In git history since commit {f.commit[:7]}: ROTATE this secret, "
               "removing it from the file does not erase history. " + tip)
    elif f.tracked:
        tip = ("File is tracked by git: if it was ever committed, ROTATE this secret first, "
               "deleting it won't erase git history. " + tip)
    return tip


# --------------------------------------------------------------------------- #
# Parsing helpers
# --------------------------------------------------------------------------- #

def strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments and trailing commas (JSON with comments)."""
    out: List[str] = []
    i, n = 0, len(text)
    in_str = False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
            out.append(c)
            i += 1
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end == -1 else end + 2
        else:
            out.append(c)
            i += 1
    result = "".join(out)
    # trailing commas ,] or ,} outside strings: string literals match first and are kept as-is
    return re.sub(r'"(?:\\.|[^"\\])*"|,(\s*[\]}])', lambda m: m.group(1) or m.group(0), result)


def parse_structured(path: Path, text: str) -> Optional[Any]:
    suffix = path.suffix.lower()
    if suffix in (".json", ".jsonc"):
        for candidate in (text, strip_jsonc(text)):
            try:
                return json.loads(candidate)
            except ValueError:
                continue
        return None
    if suffix == ".toml" and tomllib is not None:
        try:
            return tomllib.loads(text)
        except Exception:  # noqa: BLE001 - any parse error -> fall back to text scan
            return None
    return None


def walk_strings(obj: Any, path: str = "") -> Iterator[Tuple[str, str, str]]:
    """Yield ``(json_path, key, value)`` for every string value in a JSON/TOML tree."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            child = f"{path}.{key}" if path else str(key)
            if isinstance(value, str):
                yield child, str(key), value
            else:
                yield from walk_strings(value, child)
    elif isinstance(obj, list):
        parent_key = path.rsplit(".", 1)[-1] if path else ""
        for idx, value in enumerate(obj):
            child = f"{path}[{idx}]"
            if isinstance(value, str):
                yield child, parent_key, value
            else:
                yield from walk_strings(value, child)


def line_of(text: str, needle: str) -> int:
    for candidate in (needle, json.dumps(needle)[1:-1]):
        idx = text.find(candidate)
        if idx != -1:
            return text.count("\n", 0, idx) + 1
    return 1


# --------------------------------------------------------------------------- #
# Scanning
# --------------------------------------------------------------------------- #

def scan_text(text: str, path: Path, display_path: Optional[str] = None) -> List[Finding]:
    """Scan already-read file content. Pure function: no git, no ignore file."""
    display = display_path or str(path)
    findings: List[Finding] = []
    seen: Set[Tuple[str, Any]] = set()

    def add(rule: Rule, secret: str, line: int, context: Optional[str]) -> None:
        key = (secret, context if context is not None else line)
        if key in seen:
            return
        seen.add(key)
        findings.append(Finding(path, display, line, rule.id, rule.description, secret, context))

    data = parse_structured(path, text)
    if data is not None:
        for json_path, key, value in walk_strings(data):
            found_any = False
            for rule, secret, _s, _e in find_secrets(value):
                found_any = True
                add(rule, secret, line_of(text, secret), json_path)
            if not found_any and is_secret_key(key):
                secret = literal_secret_value(value)
                if secret:
                    add(KEY_VALUE_RULE, secret, line_of(text, secret), json_path)
        return findings

    for lineno, line in enumerate(text.splitlines(), start=1):
        if "agent-secrets: ignore" in line:
            continue
        for rule, secret, _s, _e in find_secrets(line):
            add(rule, secret, lineno, None)
    return findings


def scan_file(path: Path, display_path: Optional[str] = None) -> List[Finding]:
    text = read_text(path)
    if not text:
        return []
    return scan_text(text, path, display_path)


def is_tracked(path: Path) -> Optional[bool]:
    """Whether git tracks ``path``. None if git is unavailable / not a repo."""
    try:
        proc = subprocess.run(
            ["git", "ls-files", "--error-unmatch", "--", path.name],
            cwd=str(path.parent), capture_output=True, text=True, timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    # exit codes, not stderr text: git messages are localized
    if proc.returncode == 0:
        return True
    if proc.returncode == 1:  # inside a repo, file not tracked
        return False
    return None  # 128: not a repo, or another git error


def load_ignored(root: Path) -> Set[str]:
    ignore = root / IGNORE_FILE
    if not ignore.is_file():
        return set()
    fps = set()
    for raw in ignore.read_text(encoding="utf-8").splitlines():
        entry = raw.split("#", 1)[0].strip()
        if entry:
            fps.add(entry)
    return fps


def add_to_ignore_file(root: Path, findings: Sequence[Finding]) -> int:
    """Append the findings' fingerprints to ``root``'s ignore file. Returns how many were added."""
    seen = load_ignored(root)
    lines: List[str] = []
    for f in findings:
        if f.fingerprint not in seen:
            seen.add(f.fingerprint)
            # split/join: a file name with a newline must not become an ignore entry of its own
            comment = " ".join(f"{f.display_path} {f.rule_id}".split())
            lines.append(f"{f.fingerprint}  # {comment}")
    if lines:
        ignore = root / IGNORE_FILE
        old = ignore.read_text(encoding="utf-8") if ignore.is_file() else ""
        if old and not old.endswith("\n"):
            old += "\n"
        ignore.write_text(old + "\n".join(lines) + "\n", encoding="utf-8")
    return len(lines)


def ignore_dirs(start: Path) -> List[Path]:
    """``start`` and its parents up to the git repo root: each may hold an ignore file."""
    chain = [start.resolve(), *start.resolve().parents]
    for i, d in enumerate(chain):
        if (d / ".git").exists():
            return chain[: i + 1]
    return chain[:1]  # not in a git repo: only ``start`` itself


@dataclass
class ScanResult:
    files: List[Path]
    findings: List[Finding]


def git_root(path: Path) -> Optional[Path]:
    try:
        proc = subprocess.run(["git", "rev-parse", "--show-toplevel"], cwd=str(path),
                              capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    return Path(proc.stdout.strip()) if proc.returncode == 0 else None


def history_versions(repo: Path) -> List[Tuple[str, str, str]]:
    """``(commit, path, blob)`` for each agent-file version a commit added, oldest first, each blob once."""
    # shortcut: merge commits are skipped (no -m), so a secret typed only into a merge resolution is missed
    proc = subprocess.run(["git", "log", "--all", "--reverse", "--no-renames", "--raw", "--no-abbrev",
                           "--format=%x01%H", "-z"], cwd=str(repo), capture_output=True)
    versions: List[Tuple[str, str, str]] = []
    seen: Set[str] = set()
    commit = ""
    tokens = iter(proc.stdout.decode("utf-8", errors="replace").split("\0"))
    for token in tokens:
        token = token.lstrip("\n")
        if token.startswith("\x01"):
            commit = token[1:]
        elif token.startswith(":"):  # ":100644 100644 <old blob> <new blob> M", then the path
            blob, path = token.split()[3], next(tokens, "")
            if blob.strip("0") and blob not in seen and is_agent_file(path):  # all zeros: deleted
                seen.add(blob)
                versions.append((commit, path, blob))
    return versions


def read_blobs(repo: Path, blobs: Sequence[str]) -> Dict[str, bytes]:
    proc = subprocess.run(["git", "cat-file", "--batch"], cwd=str(repo), capture_output=True,
                          input="".join(b + "\n" for b in blobs).encode())
    out, data, pos = {}, proc.stdout, 0
    for blob in blobs:  # each answer: "<blob> blob <size>\n<content>\n", or "<blob> missing\n"
        end = data.find(b"\n", pos)
        if end == -1:
            break
        header = data[pos:end].split()
        pos = end + 1
        if len(header) == 3:
            size = int(header[2])
            out[blob] = data[pos:pos + size]
            pos += size + 1
    return out


def scan_history(repo: Path) -> ScanResult:
    """Every version of every agent file in the repo's history. Each secret once, with the commit that added it."""
    ignored: Set[str] = load_ignored(repo)
    versions = history_versions(repo)
    contents = read_blobs(repo, [blob for _, _, blob in versions])
    findings: List[Finding] = []
    reported: Set[Tuple[str, str]] = set()
    for commit, path, blob in versions:
        for f in scan_text(decode_text(contents.get(blob, b"")), repo / path, path):
            if f.fingerprint in ignored or (path, f.secret) in reported:
                continue
            reported.add((path, f.secret))
            f.commit, f.tracked = commit, True
            findings.append(f)
    return ScanResult(sorted({repo / p for _, p, _ in versions}), findings)


def _display(path: Path) -> str:
    try:
        shown = Path(os.path.relpath(path)).as_posix()
        if not shown.startswith(".."):
            return shown  # under the current directory
    except ValueError:  # different drive on Windows
        shown = path.as_posix()
    try:  # elsewhere in the home directory: ~/.claude.json, not ../../../.claude.json
        return "~/" + path.resolve().relative_to(Path.home().resolve()).as_posix()
    except (ValueError, RuntimeError):  # not under home / home unknown
        return shown


def collect_files(targets: Sequence[Path], filter_files: bool = True) -> List[Tuple[Path, str]]:
    """Expand CLI targets into ``(path, display_path)`` pairs."""
    seen: Set[Path] = set()
    result: List[Tuple[Path, str]] = []
    for target in targets:
        if target.is_dir():
            for path in discover(target):
                if path.resolve() not in seen:
                    seen.add(path.resolve())
                    result.append((path, _display(path)))
        elif target.is_file():
            if filter_files and not is_agent_file(target.as_posix()):
                continue
            if target.resolve() not in seen:
                seen.add(target.resolve())
                result.append((target, _display(target)))
    return result


def scan(targets: Sequence[Path], filter_files: bool = True, check_git: bool = True,
         ignore_root: Optional[Path] = None) -> ScanResult:
    pairs = collect_files(targets, filter_files)
    starts = [t if t.is_dir() else Path(".") for t in targets]
    roots = [ignore_root] if ignore_root else [d for s in starts for d in ignore_dirs(s)]
    ignored: Set[str] = set()
    for root in roots:
        ignored |= load_ignored(root)

    findings: List[Finding] = []
    for path, display in pairs:
        file_findings = [f for f in scan_file(path, display) if f.fingerprint not in ignored]
        if file_findings and check_git:
            tracked = is_tracked(path)
            for f in file_findings:
                f.tracked = tracked
        findings.extend(file_findings)
    return ScanResult([p for p, _ in pairs], findings)
