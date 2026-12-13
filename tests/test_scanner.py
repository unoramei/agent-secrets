import json
from pathlib import Path

import pytest
from conftest import HAS_GIT, git

import fakes
from agent_secrets.files import AGENT_FILE_PATTERN, is_agent_file
from agent_secrets.scanner import IGNORE_FILE, fingerprint, is_tracked, scan, scan_text, strip_jsonc

ROOT = Path(__file__).resolve().parent.parent


def by_rule(findings):
    return sorted((f.path.name, f.rule_id, f.context) for f in findings)


def test_finds_secrets_in_agent_files(leaky_repo):
    repo, secrets = leaky_repo
    result = scan([repo], check_git=False)
    assert by_rule(result.findings) == sorted([
        ("settings.local.json", "anthropic-api-key", "permissions.allow[1]"),
        ("settings.local.json", "auth-header", "permissions.allow[2]"),
        (".mcp.json", "github-token", "mcpServers.github.env.GITHUB_PERSONAL_ACCESS_TOKEN"),
        (".mcp.json", "config-secret-value", "mcpServers.internal.headers.X-Api-Key"),
        ("AGENTS.md", "url-credentials", None),
    ])
    found = {f.secret for f in result.findings}
    assert secrets["source_code"] not in found  # src/app.py is not an agent file


def test_scan_agent_dir_directly(leaky_repo, monkeypatch):
    """`agent-secrets scan .claude`: the target itself is the agent dir."""
    repo, _ = leaky_repo
    monkeypatch.chdir(repo)
    for target in (Path(".claude"), repo / ".claude"):
        rules = sorted(f.rule_id for f in scan([target], check_git=False).findings)
        assert rules == ["anthropic-api-key", "auth-header"]


def test_line_numbers(leaky_repo):
    repo, _ = leaky_repo
    lines = {(f.path.name, f.rule_id): f.line for f in scan([repo], check_git=False).findings}
    assert lines[("AGENTS.md", "url-credentials")] == 5
    assert lines[("settings.local.json", "anthropic-api-key")] == 5


def test_jsonc_with_comments():
    tok = fakes.github()
    text = '{\n  // my servers\n  "servers": {\n    "gh": {"env": {"TOKEN": "%s"},},\n  },\n}\n' % tok
    findings = scan_text(text, Path(".vscode/mcp.json"))
    assert [(f.rule_id, f.line) for f in findings] == [("github-token", 4)]


def test_strip_jsonc_keeps_urls_in_strings():
    assert json.loads(strip_jsonc('{"u": "https://x.test//a", /* c */ "b": [1,],}')) == \
        {"u": "https://x.test//a", "b": [1]}


def test_strip_jsonc_keeps_commas_in_strings():
    assert json.loads(strip_jsonc('{"a": "x,]", "b": "y, }", // c\n}')) == {"a": "x,]", "b": "y, }"}


def test_toml_codex_config(tmp_path):
    key = fakes.openai()
    (tmp_path / ".codex").mkdir()
    (tmp_path / ".codex" / "config.toml").write_text(
        f'[mcp_servers.search]\ncommand = "npx"\nenv = {{ "SEARCH_API_KEY" = "{key}" }}\n')
    findings = scan([tmp_path], check_git=False).findings
    assert [f.rule_id for f in findings] == ["openai-api-key"]


def test_inline_ignore_in_text_files():
    tok = fakes.github()
    assert scan_text(f"token {tok}  <!-- agent-secrets: ignore -->", Path("AGENTS.md")) == []


def test_ignore_file(leaky_repo):
    repo, secrets = leaky_repo
    (repo / IGNORE_FILE).write_text(f"{fingerprint(secrets['db_pw'])}  # test fixture db\n")
    rules = [f.rule_id for f in scan([repo], check_git=False).findings]
    assert "url-credentials" not in rules
    assert len(rules) == 4


def test_ignore_file_at_repo_root_applies_to_subdir_scan(tmp_path):
    (tmp_path / ".git").mkdir()
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    pw = fakes.password()
    (pkg / "AGENTS.md").write_text(f"psql postgres://admin:{pw}@db.internal/app\n")
    assert len(scan([pkg], check_git=False).findings) == 1
    (tmp_path / IGNORE_FILE).write_text(f"{fingerprint(pw)}  # fixture\n")
    assert scan([pkg], check_git=False).findings == []


def test_clean_repo(tmp_path):
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text(
        json.dumps({"permissions": {"allow": ["Bash(npm test)", "Read(~/.zshrc)"]}}))
    (tmp_path / "CLAUDE.md").write_text("Use `pnpm`. Tokens live in 1Password: op://dev/api/token\n")
    assert scan([tmp_path], check_git=False).findings == []


@pytest.mark.parametrize("path,expected", [
    (".claude/settings.local.json", True), ("sub/.claude/agents/reviewer.md", True),
    (".mcp.json", True), (".cursor/mcp.json", True), (".vscode/mcp.json", True),
    ("AGENTS.md", True), ("pkg/CLAUDE.md", True), ("CLAUDE.local.md", True),
    (".codex/config.toml", True), (".github/copilot-instructions.md", True),
    (".jamoa/project.md", True), (".jamoa/runs/r1/plan.md", True), ("jamoa/README.md", False),
    (".vscode/settings.json", False), ("README.md", False), ("src/claude.py", False),
    ("docs/AGENTS.md.bak", False),
    # a Claude Code worktree is a full checkout: only its own agent files count
    (".claude/worktrees/feat/src/app.py", False), (".claude/worktrees/feat/README.md", False),
    (".claude/worktrees/feat/AGENTS.md", True),
    ("repo/.claude/worktrees/feat/.claude/settings.local.json", True),
])
def test_is_agent_file(path, expected):
    assert is_agent_file(path) is expected


def test_precommit_regex_in_sync():
    hooks = (ROOT / ".pre-commit-hooks.yaml").read_text()
    assert f"files: '{AGENT_FILE_PATTERN}'" in hooks


@pytest.mark.skipif(not HAS_GIT, reason="git not installed")
def test_tracked_flag(leaky_repo):
    repo, _ = leaky_repo
    git(repo, "init", "-q")
    git(repo, "add", "AGENTS.md")
    tracked = {f.path.name: f.tracked for f in scan([repo]).findings}
    assert tracked["AGENTS.md"] is True
    assert tracked[".mcp.json"] is False
    hint = next(f.hint for f in scan([repo]).findings if f.path.name == "AGENTS.md")
    assert hint.startswith("File is tracked by git") and "ROTATE" in hint


@pytest.mark.skipif(not HAS_GIT, reason="git not installed")
def test_tracked_unknown_outside_repo(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))  # don't find an outer repo
    monkeypatch.setenv("LANGUAGE", "de")  # git's message may be localized; the exit code is not
    (tmp_path / "AGENTS.md").write_text("x\n")
    assert is_tracked(tmp_path / "AGENTS.md") is None
