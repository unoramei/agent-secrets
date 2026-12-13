"""Command-line interface.

Exit codes: 0 = clean, 1 = secrets found, 2 = usage error.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List, Optional, Sequence

from . import __version__
from .files import global_files
from .fixer import manual_steps, plan
from .report import Style, print_github, print_json, print_sarif, print_text
from .scanner import IGNORE_FILE, add_to_ignore_file, collect_files, git_root, scan, scan_history

COMMANDS = ("scan", "fix", "list", "baseline")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-secrets",
        description="Find API keys and passwords leaked into AI coding agent files "
                    "(.claude/, .cursor/, .mcp.json, AGENTS.md, ...).",
    )
    parser.add_argument("--version", action="version", version=f"agent-secrets {__version__}")
    sub = parser.add_subparsers(dest="command")

    p_scan = sub.add_parser("scan", help="scan for secrets (default command)")
    p_scan.add_argument("paths", nargs="*", help="directories or files (default: .)")
    p_scan.add_argument("--global", dest="global_scan", action="store_true",
                        help="scan your user-level config instead (~/.claude.json, ~/.claude/settings.json, "
                             "~/.cursor/mcp.json, ~/.codex/config.toml, Claude Desktop)")
    p_scan.add_argument("--include-transcripts", action="store_true",
                        help="with --global: also scan session transcripts in ~/.claude/projects/")
    p_scan.add_argument("--history", action="store_true",
                        help="scan every past version of agent files in the git repo, "
                             "and say which commit added each secret")
    p_scan.add_argument("--format", choices=("text", "json", "github", "sarif"), default="text",
                        help="github = GitHub Actions ::error annotations, sarif = GitHub code scanning")
    p_scan.add_argument("--no-filter", action="store_true",
                        help="scan given files even if they don't look like agent files")
    p_scan.add_argument("--no-git", action="store_true", help="don't check whether files are tracked by git")
    p_scan.add_argument("-q", "--quiet", action="store_true", help="only print findings")

    p_fix = sub.add_parser("fix", help="show (or --apply) safe automatic fixes")
    p_fix.add_argument("path", nargs="?", default=".")
    p_fix.add_argument("--apply", action="store_true", help="actually change files")

    p_list = sub.add_parser("list", help="list the agent files that would be scanned")
    p_list.add_argument("path", nargs="?", default=".")

    p_base = sub.add_parser("baseline", help=f"stop reporting today's findings (writes {IGNORE_FILE})")
    p_base.add_argument("path", nargs="?", default=".")
    return parser


def _normalize_argv(argv: Sequence[str]) -> List[str]:
    argv = list(argv)
    if not argv or (argv[0] not in COMMANDS and argv[0] not in ("-h", "--help", "--version")):
        argv.insert(0, "scan")
    return argv


def cmd_scan(args: argparse.Namespace) -> int:
    if args.history:
        if args.global_scan or len(args.paths) > 1:
            print("agent-secrets: --history takes one repository, not --global or several paths", file=sys.stderr)
            return 2
        repo = git_root(Path(args.paths[0] if args.paths else "."))
        if repo is None:
            print(f"agent-secrets: not a git repository: {args.paths[0] if args.paths else '.'} "
                  "(--history reads git history)", file=sys.stderr)
            return 2
        result = scan_history(repo)
    elif args.global_scan:
        if args.paths:
            print("agent-secrets: --global scans your home directory config, it takes no paths", file=sys.stderr)
            return 2
        home = Path.home()
        # a fixed list of known files, so no agent-file filter; ignores come from ~/, not the cwd
        result = scan(global_files(home, args.include_transcripts), filter_files=False,
                      check_git=not args.no_git, ignore_root=home)
    else:
        if args.include_transcripts:
            print("agent-secrets: --include-transcripts only works with --global", file=sys.stderr)
            return 2
        targets = [Path(p) for p in args.paths or ["."]]
        for t in targets:
            if not t.exists():
                print(f"agent-secrets: no such file or directory: {t}", file=sys.stderr)
                return 2
        result = scan(targets, filter_files=not args.no_filter, check_git=not args.no_git)
    if args.format == "json":
        print_json(result)
    elif args.format == "github":
        print_github(result)
    elif args.format == "sarif":
        print_sarif(result)
    else:
        print_text(result, quiet=args.quiet)
    return 1 if result.findings else 0


def cmd_fix(args: argparse.Namespace) -> int:
    root = Path(args.path)
    if not root.is_dir():
        print(f"agent-secrets: not a directory: {root}", file=sys.stderr)
        return 2
    s = Style(sys.stdout)
    result = scan([root])
    fixes = plan(root, result.findings)
    manual = manual_steps(result.findings, fixes)

    if not fixes and not manual:
        print(s.green("ok Nothing to fix."))
        return 0

    rotate = sorted({f.display_path for f in result.findings if f.tracked})
    if rotate:
        print(s.red(s.bold("ROTATE FIRST if these files were ever committed (git history keeps the secrets):")))
        for p in rotate:
            print(s.red(f"  - {p}"))
        print()

    if fixes:
        print(s.bold("Automatic fixes" + ("" if args.apply else " (dry run, add --apply)") + ":"))
        for fx in fixes:
            if args.apply:
                fx.apply()
                print(s.green("  done ") + fx.description)
            else:
                print("  - " + fx.description)
            for line in fx.details:
                print(s.dim(f"      {line}"))
        print()

    if manual:
        print(s.bold("Manual steps:"))
        for f in manual:
            print(f"  - {f.display_path}:{f.line} {s.yellow(f.rule_id)} {f.redacted}")
            print(s.dim(f"      {f.hint}"))
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    target = Path(args.path)
    if not target.exists():
        print(f"agent-secrets: no such file or directory: {target}", file=sys.stderr)
        return 2
    for p, _ in collect_files([target]):
        print(p.as_posix())
    return 0


def cmd_baseline(args: argparse.Namespace) -> int:
    root = Path(args.path)
    if not root.is_dir():
        print(f"agent-secrets: not a directory: {root}", file=sys.stderr)
        return 2
    s = Style(sys.stdout)
    added = add_to_ignore_file(root, scan([root], check_git=False).findings)
    if not added:
        print(s.green("ok Nothing to baseline."))
        return 0
    print(f"Added {added} fingerprint(s) to {(root / IGNORE_FILE).as_posix()}. `scan` no longer reports them.")
    print(s.yellow("These secrets are still in your files: rotate them and take them out."))
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(_normalize_argv(sys.argv[1:] if argv is None else argv))
    if args.command == "fix":
        return cmd_fix(args)
    if args.command == "list":
        return cmd_list(args)
    if args.command == "baseline":
        return cmd_baseline(args)
    return cmd_scan(args)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
