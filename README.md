# agent-secrets

**Your AI coding agent is saving your API keys in files you commit.**

You click *"Yes, and don't ask again"* on `curl -H "Authorization: Bearer sk-..."`.
Claude Code saves that **entire command, token included**, into `.claude/settings.local.json`.
You paste a GitHub token into `.mcp.json` "just to try the server". You write the staging DB URL
into `AGENTS.md` so the agent can run migrations. Then `git add .`.

A recent scan reported passwords and keys in **1,122 public GitHub files** that came from exactly
these "always allow" rules. Generic secret scanners don't understand agent config files, so they
miss most of it, or don't tell you *why* it's there or how to fix it.

`agent-secrets` does one thing: scans AI agent files for secrets and tells you how to fix them.

```text
$ agent-secrets
agent-secrets 0.1.0: scanned 3 agent file(s)

.mcp.json [tracked by git!]
  L6    github-token                 ghp_rB… (40 chars)  mcpServers.github.env.GITHUB_PERSONAL_ACCESS_TOKEN
        -> File is tracked by git: if it was ever committed, ROTATE this secret first...

.claude/settings.local.json
  L5    anthropic-api-key            sk-ant… (106 chars)  permissions.allow[1]
        -> Saved by an 'always allow' approval. Remove this rule (`agent-secrets fix`)...
  L6    auth-header                  q7wi75… (32 chars)  permissions.allow[2]

x 3 secret(s) in 2 file(s). Run `agent-secrets fix` to see suggested fixes.
```

- **Zero dependencies, no AI, no network.** Pure Python standard library. Runs in milliseconds.
- **Understands the files.** Parses JSON / JSONC / TOML and tells you *where*: `permissions.allow[2]`,
  `mcpServers.github.env.GITHUB_TOKEN`, not just a line number.
- **Knows git.** Flags secrets in tracked files: deleting them is not enough, you must rotate.
- **Never prints your secrets.** Output shows only a short prefix and the length.
- **Fixes what's safe to fix.** Removes leaked permission rules, replaces secrets in `.mcp.json`
  `env` / `headers` with `${VAR}` references, hardens `.gitignore`. Dry run by default.

## Install

```bash
pipx install git+https://github.com/unoramei/agent-secrets
# or: pip install git+https://github.com/unoramei/agent-secrets
```

## Use

```bash
agent-secrets                 # scan the current directory (same as: agent-secrets scan .)
agent-secrets scan ~/code     # scan another directory
agent-secrets list            # which files would be scanned
agent-secrets fix             # show safe automatic fixes (dry run)
agent-secrets fix --apply     # apply them
agent-secrets baseline        # stop reporting today's findings, keep catching new ones
agent-secrets --global        # scan your home directory config (~/.claude.json, ...) instead
agent-secrets --history       # scan every past version of agent files, with the commit that added each secret
agent-secrets --format json   # machine-readable output (contains fingerprints, never secrets)
agent-secrets --format github # GitHub Actions ::error annotations
agent-secrets --format sarif  # SARIF 2.1.0, for GitHub code scanning
```

Exit codes: `0` clean, `1` secrets found, `2` usage error.

### As a pre-commit hook

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/unoramei/agent-secrets
    rev: v0.1.0
    hooks:
      - id: agent-secrets
```

### In CI (GitHub Actions)

```yaml
- uses: actions/checkout@v4
- uses: unoramei/agent-secrets@v0
  # with:
  #   path: .                  # directory or file to scan
  #   fail-on-findings: true   # false = annotate only, don't fail the job
```

Findings show up as error annotations on the pull request diff. Without the action:

```yaml
- run: pipx run --spec git+https://github.com/unoramei/agent-secrets agent-secrets
```

To get alerts in the repository's **Security > Code scanning** tab, upload the SARIF report
(the job needs `permissions: security-events: write`):

```yaml
- run: pipx run --spec git+https://github.com/unoramei/agent-secrets agent-secrets --format sarif > agent-secrets.sarif
  continue-on-error: true   # exit code 1 = secrets found; still upload the report
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: agent-secrets.sarif
```

## What it scans

| Agent / tool | Files |
|---|---|
| Claude Code | `.claude/**` (settings, agents, commands, skills, hooks), `CLAUDE.md`, `CLAUDE.local.md`, `.mcp.json` |
| Cursor | `.cursor/**`, `.cursorrules` |
| Codex | `.codex/**` (incl. `config.toml`), `AGENTS.md` |
| Gemini CLI | `.gemini/**`, `GEMINI.md` |
| VS Code / Copilot | `.vscode/mcp.json`, `.github/copilot-instructions.md` |
| Windsurf, Cline, Roo, Continue, Kiro, OpenCode, Amazon Q, Zed, Aider | their config dirs / files |
| Claude Desktop | `claude_desktop_config.json` |
| [jamoa](https://github.com/unoramei/jamoa) | `.jamoa/**` (project brief, team map, handoffs, journal) |

### Your own machine: `--global`

Not everything leaks through a repo. `agent-secrets --global` scans the user-level config in your home
directory instead of a project:

- `~/.claude/settings.json` and `~/.claude.json` (Claude Code: permissions, MCP servers)
- `~/.cursor/mcp.json`, `~/.codex/config.toml`
- Claude Desktop's `claude_desktop_config.json` (macOS, Windows and Linux locations)

Session transcripts in `~/.claude/projects/` are skipped. Add `--include-transcripts` to scan them too;
that folder is often hundreds of megabytes, so it can take minutes. False positives go in
`~/.agent-secrets-ignore`.

## What it detects

Anthropic, OpenAI, GitHub, GitLab, AWS, Google, Slack, Stripe (live), Hugging Face, npm, Groq and
Telegram bot tokens; private keys; credentials in `Authorization` headers, URLs
(`postgres://user:pass@...`), CLI flags (`--password=...`) and env assignments (`API_TOKEN=...`);
plus literal values under secret-looking keys in MCP `env` / `headers` blocks.

Placeholders like `${GITHUB_TOKEN}`, `<your-key>`, `xxxx`, `op://vault/item` are ignored.

## False positive?

- Text files: add `agent-secrets: ignore` on the same line.
- Any file: add the finding's fingerprint (from `--format json`) to `.agent-secrets-ignore`:
  ```
  3f9a1c0b7d2e4f6a  # test fixture, not a real key
  ```

## Adopting it on a repo that already has findings

`agent-secrets baseline` appends the fingerprint of every current finding to `.agent-secrets-ignore`
(`<fingerprint>  # <path> <rule>`). After that `scan` exits `0` and only reports secrets added later,
so you can turn on the pre-commit hook or CI check today and clean up at your own pace.

A baseline hides findings, it does not fix them: the secrets are still in your files, so rotate them.
A fingerprint is a short hash of the secret. For a random API key that reveals nothing, but a short or
guessable password can be confirmed from it, so rotate those before you commit the ignore file.

## Found a secret? Do this, in this order

1. **Rotate it** at the provider. If the file was ever committed or pushed, the secret is in git history,
   so deleting the line does not help.
2. Run `agent-secrets fix`. In `.mcp.json` it turns each `env` / `headers` secret into a reference
   (`"${GITHUB_TOKEN}"`, which Claude Code expands) and lists the `export` lines you need.
3. Put the new value in that environment variable or a secret manager, then run `agent-secrets fix --apply`.

## Built with agents

This project is developed mostly by AI coding agents, guided by [`AGENTS.md`](AGENTS.md) and
[`docs/ROADMAP.md`](docs/ROADMAP.md). Contributions from humans and agents are welcome:
pick a task from the roadmap, follow `AGENTS.md`, open a small PR.

## License

MIT
