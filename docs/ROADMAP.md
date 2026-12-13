# Roadmap

Each task is sized for one agent session and one PR. Give an agent the task text as-is,
plus "follow AGENTS.md". Acceptance criteria are the definition of done.

## v0.2: reach

### T1. GitHub Action (done)
Add `action.yml` (composite action) so users can write `uses: <owner>/agent-secrets@v0`.
- Installs the package from the action's own checkout and runs `agent-secrets scan`.
- Input `path` (default `.`), input `fail-on-findings` (default `true`).
- Writes findings as `::error file=...,line=...::` annotations so they appear on the PR diff.
- **Done when:** a workflow in `.github/workflows/self-test.yml` uses the action on a fixture
  directory built at runtime and asserts it fails.

### T2. SARIF output (done)
`agent-secrets scan --format sarif` so results show up in GitHub code scanning.
- **Done when:** output validates against SARIF 2.1.0 schema (vendor the schema under `tests/`),
  contains rule metadata for every rule in `RULES`, and still never contains a full secret.

### T3. `agent-secrets baseline` (done)
Write fingerprints of all current findings into `.agent-secrets-ignore` with a comment per line
(`<fingerprint>  # <path> <rule>`), so teams can adopt the tool on a dirty repo.
- **Done when:** `baseline` then `scan` exits 0; a new secret added afterwards is still reported.

### T4. Scan the home directory configs (done)
`agent-secrets scan --global` scans user-level files: `~/.claude/settings.json`,
`~/.claude.json` (MCP servers), `~/.cursor/mcp.json`, `~/.codex/config.toml`,
Claude Desktop's `claude_desktop_config.json` (macOS + Windows + Linux paths).
- Skip `~/.claude/projects/` (transcripts, large) unless `--include-transcripts`.
- **Done when:** tests use a fake `HOME` via monkeypatch for all three OS layouts.

## v0.3: smarter fixes

### T5. Auto-fix MCP env literals (done)
For `.mcp.json` (Claude Code expands `${VAR}`), offer: replace the literal with `"${VAR_NAME}"`
and print the `export VAR_NAME=...` line the user must add to their shell / secret manager.
- Only for clients known to expand env vars; table of client -> syntax in `fixer.py`.
- **Done when:** dry-run shows the diff; `--apply` rewrites JSON preserving key order.

### T6. Git history scan (done)
`agent-secrets scan --history` runs over every past version of agent files
(`git log -p --all -- <agent files>`), reporting the commit that introduced each secret.
- **Done when:** a test repo where a secret was committed then deleted is still reported, with
  the commit SHA.

### T7. More providers
Add rules with tests for: Azure OpenAI, Mistral, Cohere, DeepSeek, OpenRouter, Perplexity,
Supabase (service role JWT), Vercel, Cloudflare, DigitalOcean, SendGrid, Twilio, Sentry DSN.
- One rule per PR is fine. Each needs a positive and a negative test (see AGENTS.md rule 4).

## Next project in the toolkit

### pkg-guard (separate package, same repo later)
A `PreToolUse` hook for Claude Code that intercepts `npm install` / `pip install` / `uv add` /
`pnpm add`, checks the registry (exists? created < 30 days ago? downloads?) and blocks
hallucinated or suspicious packages (slopsquatting).
