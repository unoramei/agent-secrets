"""Human and machine readable output. Never prints a full secret."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Dict, List, Optional, TextIO
from urllib.parse import quote

from . import __version__
from .rules import KEY_VALUE_RULE, RULES
from .scanner import Finding, ScanResult

SARIF_SCHEMA_URI = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"


class Style:
    def __init__(self, stream: TextIO):
        self.on = hasattr(stream, "isatty") and stream.isatty() and "NO_COLOR" not in os.environ

    def _c(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.on else text

    def red(self, t: str) -> str: return self._c("31", t)
    def green(self, t: str) -> str: return self._c("32", t)
    def yellow(self, t: str) -> str: return self._c("33", t)
    def dim(self, t: str) -> str: return self._c("2", t)
    def bold(self, t: str) -> str: return self._c("1", t)


def print_text(result: ScanResult, stream: Optional[TextIO] = None, quiet: bool = False) -> None:
    stream = stream or sys.stdout
    s = Style(stream)
    w = stream.write
    if not quiet:
        w(s.dim(f"agent-secrets {__version__}: scanned {len(result.files)} agent file(s)\n\n"))

    grouped: Dict[str, List[Finding]] = {}
    for f in result.findings:
        grouped.setdefault(f.display_path, []).append(f)

    for display, items in grouped.items():
        flag = s.red(" [tracked by git!]") if items[0].tracked else ""
        w(s.bold(display) + flag + "\n")
        for f in items:
            where = (f"  {f.context}" if f.context else "") + (f"  (commit {f.commit[:7]})" if f.commit else "")
            w(f"  L{f.line:<4} {s.yellow(f'{f.rule_id:<28}')} {f.redacted}{s.dim(where)}\n")
            w(s.dim(f"        -> {f.hint}\n"))
        w("\n")

    if result.findings:
        w(s.red(f"x {len(result.findings)} secret(s) in {len(grouped)} file(s).") +
          " Run `agent-secrets fix` to see suggested fixes.\n")
    elif not quiet:
        w(s.green("ok No secrets found in AI agent files.\n"))


def print_json(result: ScanResult, stream: Optional[TextIO] = None) -> None:
    stream = stream or sys.stdout
    payload = {
        "version": __version__,
        "files_scanned": len(result.files),
        "findings": [f.to_dict() for f in result.findings],
    }
    # ASCII escapes: a pipe on Windows uses the locale encoding, and readers expect UTF-8
    stream.write(json.dumps(payload, indent=2) + "\n")


def _message(f: Finding) -> str:
    """One-line description of a finding for CI output. Redacted, like everything else."""
    where = f" at {f.context}" if f.context else ""
    return f"{f.description}: {f.redacted}{where}. {f.hint}"


def _gh_escape(value: str, prop: bool = False) -> str:
    """Escape for a GitHub workflow command, so scanned file content can't inject commands."""
    value = value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return value.replace(":", "%3A").replace(",", "%2C") if prop else value


def print_github(result: ScanResult, stream: Optional[TextIO] = None) -> None:
    """GitHub Actions annotations: one ``::error`` per finding, shown on the PR diff."""
    stream = stream or sys.stdout
    for f in result.findings:
        stream.write(f"::error file={_gh_escape(f.display_path, True)},line={f.line},"
                     f"title={_gh_escape(f.rule_id, True)}::{_gh_escape(_message(f))}\n")


def _sarif_uri(display_path: str) -> str:
    path = Path(display_path)
    return path.as_uri() if path.is_absolute() else quote(display_path)


def print_sarif(result: ScanResult, stream: Optional[TextIO] = None) -> None:
    """SARIF 2.1.0, for GitHub code scanning. Never contains a full secret."""
    stream = stream or sys.stdout
    rules = (*RULES, KEY_VALUE_RULE)
    index = {rule.id: i for i, rule in enumerate(rules)}
    payload = {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "agent-secrets",
                "version": __version__,
                "informationUri": "https://github.com/unoramei/agent-secrets",
                "rules": [{"id": rule.id,
                           "shortDescription": {"text": rule.description},
                           "defaultConfiguration": {"level": "error"}} for rule in rules],
            }},
            "results": [{
                "ruleId": f.rule_id,
                "ruleIndex": index[f.rule_id],
                "level": "error",
                "message": {"text": _message(f)},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": _sarif_uri(f.display_path)},
                    "region": {"startLine": f.line},
                }}],
                # same secret in the same place stays one alert across runs
                "partialFingerprints": {"secretHash/v1": f.fingerprint},
            } for f in result.findings],
        }],
    }
    # ASCII-only (default ensure_ascii): `> results.sarif` stays valid UTF-8 on a cp1252 console
    stream.write(json.dumps(payload, indent=2) + "\n")
