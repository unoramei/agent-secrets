# AGENTS.md

Instructions for AI coding agents (Claude Code, Codex, Cursor, ...) working on this repo.
Humans: this is also the fastest way to understand the codebase.

## What this project is

`agent-secrets` finds API keys and passwords that leak into AI agent files:
`.claude/settings.local.json` ("always allow" rules that saved a command with a token),
`.mcp.json` / `.cursor/mcp.json` (literal tokens in `env` / `headers`), `AGENTS.md`, `CLAUDE.md`, etc.
It is a CLI plus a pre-commit hook. No AI, no network, no runtime dependencies.

## Commands

```bash
pip install -e ".[dev]"        # install
python -m pytest -q            # run all tests (must stay green, takes < 1s)
python -m agent_secrets .      # dogfood: scan this repo (must exit 0)
```

## Map

| File | Responsibility |
|---|---|
| `src/agent_secrets/rules.py` | Secret regexes (`RULES`), placeholder filter, secret-looking config keys |
| `src/agent_secrets/files.py` | `AGENT_FILE_PATTERN`: which files are "agent files"; discovery; `global_files()`: user-level config for `scan --global` |
| `src/agent_secrets/scanner.py` | Parses JSON/JSONC/TOML structurally (gives `context` like `permissions.allow[2]`), falls back to line scan; `Finding`; git-tracked check; ignore file; `scan_history()` for `scan --history` |
| `src/agent_secrets/fixer.py` | Safe automatic fixes (permission rules, `.mcp.json` secrets to `${VAR}`, `.gitignore`); `ENV_REFERENCE`: which MCP files get `${VAR}` |
| `src/agent_secrets/report.py` | Text / JSON / GitHub annotation / SARIF output |
| `src/agent_secrets/cli.py` | `scan` (default), `fix`, `list`, `baseline` |
| `action.yml` | Composite GitHub Action: installs this checkout, runs `scan --format github`; exercised by `.github/workflows/self-test.yml` |
| `tests/fakes.py` | Builds fake secrets at runtime |
| `tests/sarif-schema-2.1.0.json` | Vendored OASIS SARIF schema (errata01); `test_sarif_output` validates against it |

## Hard rules

1. **Never write a literal, real-looking secret anywhere in this repo**, including tests, docs and
   commit messages. GitHub push protection will block the push and our own scanner will flag it.
   Use `tests/fakes.py`, which assembles tokens at runtime (`"gh" + "p_" + ...`).
2. **Never print a full secret.** All output goes through `Finding.redacted` / `Finding.to_dict()`.
   `test_scan_exit_code_and_no_secret_leak` guards this; keep it passing.
3. **Zero runtime dependencies.** Standard library only, Python 3.9+. Dev-only deps go in `[dev]`.
4. **Every new rule needs** a positive test, at least one negative test (placeholder / look-alike),
   and must keep the full suite free of new false positives.
5. **`AGENT_FILE_PATTERN` is duplicated in `.pre-commit-hooks.yaml`.** Change both;
   `test_precommit_regex_in_sync` fails otherwise.
6. **Do not delete, skip or weaken a failing test to make the suite pass.** Fix the code, or stop and
   explain why the test is wrong. (Yes, we're a security tool. Yes, this happens.)
7. Order in `RULES` matters: provider-specific rules before generic ones (overlapping matches are
   dropped in favour of the earlier rule).
8. `fix` must be dry-run by default and must never create backup copies of files that contain secrets.

## Workflow

- Pick a task from `docs/ROADMAP.md`. One task = one branch = one small PR.
- Write the test first, then the code. Run the full suite and the dogfood scan before finishing.
- In the PR description, list what you did NOT do or were unsure about.
