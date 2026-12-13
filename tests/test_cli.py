import json
import os
import re
import subprocess
import sys
from pathlib import Path

import jsonschema
import pytest
from conftest import HAS_GIT, git

import fakes
from agent_secrets.cli import main
from agent_secrets.rules import KEY_VALUE_RULE, RULES
from agent_secrets.scanner import IGNORE_FILE, fingerprint

SARIF_SCHEMA = json.loads((Path(__file__).parent / "sarif-schema-2.1.0.json").read_text(encoding="utf-8"))


@pytest.fixture
def in_dir(monkeypatch):
    def enter(path):
        monkeypatch.chdir(path)
    return enter


def test_scan_exit_code_and_no_secret_leak(leaky_repo, capsys, in_dir):
    repo, secrets = leaky_repo
    in_dir(repo)
    assert main(["scan", "--no-git"]) == 1
    out = capsys.readouterr().out
    for value in secrets.values():
        assert value not in out  # never print a full secret
    assert ".mcp.json" in out and "5 secret(s) in 3 file(s)" in out


def test_default_command_is_scan(leaky_repo, capsys):
    repo, _ = leaky_repo
    assert main([str(repo), "--no-git"]) == 1


def test_json_output(leaky_repo, capsys):
    repo, secrets = leaky_repo
    assert main(["scan", str(repo), "--format", "json", "--no-git"]) == 1
    raw = capsys.readouterr().out
    data = json.loads(raw)
    assert len(data["findings"]) == 5
    assert {"path", "line", "rule", "fingerprint", "hint"} <= set(data["findings"][0])
    for value in secrets.values():
        assert value not in raw


def test_json_output_is_utf8_safe_through_a_pipe(leaky_repo):
    """On Windows a pipe gets the locale encoding (cp1252): "…" in `redacted` became byte 0x85."""
    repo, _ = leaky_repo
    env = {k: v for k, v in os.environ.items() if k != "PYTHONUTF8"}
    env["PYTHONIOENCODING"] = "cp1252"
    out = subprocess.run([sys.executable, "-m", "agent_secrets", "scan", str(repo), "--format", "json", "--no-git"],
                         capture_output=True, env=env).stdout
    data = json.loads(out.decode("utf-8"))
    assert any("…" in f["redacted"] for f in data["findings"])


def test_github_annotations(leaky_repo, capsys, in_dir):
    repo, secrets = leaky_repo
    in_dir(repo)
    assert main(["scan", "--format", "github", "--no-git"]) == 1
    out = capsys.readouterr().out
    lines = out.splitlines()
    assert len(lines) == 5 and all(line.startswith("::error file=") for line in lines)
    assert "::error file=AGENTS.md,line=5,title=url-credentials::Password embedded in a URL" in out
    for value in secrets.values():
        assert value not in out


def test_github_annotations_escape_file_content(tmp_path, capsys, in_dir):
    """Scanned files are untrusted: their content must not inject workflow commands."""
    in_dir(tmp_path)
    (tmp_path / ".mcp.json").write_text(json.dumps(
        {"mcpServers": {"x\n::warning::pwned": {"env": {"API_TOKEN": fakes.generic()}}}}))
    assert main(["scan", "--format", "github", "--no-git"]) == 1
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 1 and lines[0].startswith("::error file=.mcp.json,") and "%0A" in lines[0]


def test_sarif_output(leaky_repo, capsys, in_dir):
    repo, secrets = leaky_repo
    in_dir(repo)
    assert main(["scan", "--format", "sarif", "--no-git"]) == 1
    raw = capsys.readouterr().out
    sarif = json.loads(raw)
    jsonschema.validate(sarif, SARIF_SCHEMA)
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    assert [r["id"] for r in rules] == [r.id for r in RULES] + [KEY_VALUE_RULE.id]
    assert all(r["shortDescription"]["text"] for r in rules)
    assert len(run["results"]) == 5
    for res in run["results"]:
        assert rules[res["ruleIndex"]]["id"] == res["ruleId"]
    locations = {(res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
                  res["locations"][0]["physicalLocation"]["region"]["startLine"]) for res in run["results"]}
    assert ("AGENTS.md", 5) in locations and (".claude/settings.local.json", 5) in locations
    for value in secrets.values():
        assert value not in raw  # never a full secret
    raw.encode("ascii")  # safe to redirect into a file on any console encoding


def test_sarif_clean_run_is_valid(tmp_path, capsys):
    """Code scanning needs a valid file with empty results to close old alerts."""
    (tmp_path / "AGENTS.md").write_text("# nothing secret here\n")
    assert main(["scan", str(tmp_path), "--format", "sarif"]) == 0
    sarif = json.loads(capsys.readouterr().out)
    jsonschema.validate(sarif, SARIF_SCHEMA)
    assert sarif["runs"][0]["results"] == []
    assert len(sarif["runs"][0]["tool"]["driver"]["rules"]) == len(RULES) + 1


def test_clean_exit_zero(tmp_path, capsys):
    (tmp_path / "AGENTS.md").write_text("# nothing secret here\n")
    assert main(["scan", str(tmp_path)]) == 0
    assert "No secrets found" in capsys.readouterr().out


def test_missing_path(capsys):
    assert main(["scan", "/definitely/not/here"]) == 2


def test_explicit_files_are_filtered(leaky_repo, capsys):
    """pre-commit passes every staged file; non-agent files must be skipped."""
    repo, _ = leaky_repo
    assert main(["scan", str(repo / "src" / "app.py")]) == 0
    assert main(["scan", "--no-filter", "--no-git", str(repo / "src" / "app.py")]) == 1


def test_baseline_hides_current_findings_only(leaky_repo, capsys, in_dir):
    repo, secrets = leaky_repo
    in_dir(repo)
    ignore = repo / IGNORE_FILE
    ignore.write_text("0123456789abcdef  # kept by hand")  # existing entry, no trailing newline

    assert main(["baseline"]) == 0
    out = capsys.readouterr().out
    lines = ignore.read_text().splitlines()
    assert lines[0] == "0123456789abcdef  # kept by hand"
    assert len(lines) == 6 and all(re.fullmatch(r"[0-9a-f]{16}  # \S+ \S+", line) for line in lines[1:])
    assert f"{fingerprint(secrets['db_pw'])}  # AGENTS.md url-credentials" in lines
    assert "5 fingerprint(s)" in out and "rotate" in out
    for value in secrets.values():
        assert value not in out and value not in ignore.read_text()

    assert main(["scan", "--no-git"]) == 0
    assert main(["baseline"]) == 0  # nothing new: file untouched
    assert ignore.read_text().splitlines() == lines
    capsys.readouterr()

    (repo / "CLAUDE.md").write_text(f"deploy key: {fakes.stripe()}\n")  # leaked after the baseline
    assert main(["scan", "--no-git"]) == 1
    out = capsys.readouterr().out
    assert "stripe-live-key" in out and "1 secret(s) in 1 file(s)" in out


def test_list(leaky_repo, capsys, in_dir):
    repo, _ = leaky_repo
    in_dir(repo)
    assert main(["list"]) == 0
    listed = capsys.readouterr().out.split()
    assert sorted(listed) == [".claude/settings.local.json", ".mcp.json", "AGENTS.md"]


def test_list_missing_path(tmp_path, capsys):
    assert main(["list", str(tmp_path / "no-such-dir")]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "no such file or directory" in captured.err


def test_list_single_file(leaky_repo, capsys):
    repo, _ = leaky_repo
    assert main(["list", str(repo / ".mcp.json")]) == 0
    assert capsys.readouterr().out.split() == [(repo / ".mcp.json").as_posix()]


@pytest.mark.skipif(not HAS_GIT, reason="git not installed")
def test_fix_dry_run_then_apply(leaky_repo, capsys):
    repo, secrets = leaky_repo
    git(repo, "init", "-q")
    settings = repo / ".claude" / "settings.local.json"
    before = settings.read_text()

    assert main(["fix", str(repo)]) == 0
    out = capsys.readouterr().out
    assert "dry run" in out and "remove 2 permission rule(s)" in out
    assert settings.read_text() == before  # dry run changes nothing
    assert not (repo / ".gitignore").exists()

    assert main(["fix", str(repo), "--apply"]) == 0
    capsys.readouterr()
    allow = json.loads(settings.read_text())["permissions"]["allow"]
    assert allow == ["Bash(npm run test:*)"]
    assert ".claude/settings.local.json" in (repo / ".gitignore").read_text()

    # second run: settings are clean, only manual steps remain
    assert main(["fix", str(repo)]) == 0
    out = capsys.readouterr().out
    assert "permission rule" not in out and "Manual steps" in out


@pytest.mark.skipif(not HAS_GIT, reason="git not installed")
def test_fix_warns_to_rotate_tracked(leaky_repo, capsys):
    repo, _ = leaky_repo
    git(repo, "init", "-q")
    git(repo, "add", ".mcp.json")
    main(["fix", str(repo)])
    assert "ROTATE FIRST" in capsys.readouterr().out


def test_fix_mcp_env_literals_dry_run_then_apply(leaky_repo, capsys):
    repo, secrets = leaky_repo
    mcp = repo / ".mcp.json"
    before = mcp.read_text()

    assert main(["fix", str(repo)]) == 0
    out = capsys.readouterr().out
    assert ".mcp.json: replace 2 hard-coded secret(s) with ${VAR} references" in out
    assert '-> "${GITHUB_PERSONAL_ACCESS_TOKEN}"' in out and '-> "${INTERNAL_X_API_KEY}"' in out
    assert "export GITHUB_PERSONAL_ACCESS_TOKEN=..." in out and "export INTERNAL_X_API_KEY=..." in out
    assert mcp.read_text() == before  # dry run changes nothing
    for value in secrets.values():
        assert value not in out

    assert main(["fix", str(repo), "--apply"]) == 0
    capsys.readouterr()
    servers = json.loads(mcp.read_text())["mcpServers"]
    assert list(servers) == ["github", "internal", "clean"]  # key order kept
    assert list(servers["github"]) == ["command", "args", "env"]
    assert servers["github"]["env"] == {"GITHUB_PERSONAL_ACCESS_TOKEN": "${GITHUB_PERSONAL_ACCESS_TOKEN}"}
    assert servers["internal"]["headers"] == {"X-Api-Key": "${INTERNAL_X_API_KEY}"}
    assert servers["clean"]["env"] == {"API_TOKEN": "${API_TOKEN}"}
    assert main(["scan", str(mcp), "--no-git", "-q"]) == 0


def test_fix_mcp_keeps_the_rest_of_a_value_and_avoids_clashing_names(tmp_path, capsys):
    a, b, tok = fakes.generic(30), fakes.github(), fakes.generic(26)
    (tmp_path / ".mcp.json").write_text(json.dumps({"mcpServers": {
        "one": {"command": "x", "env": {"API_KEY": a}},
        "two": {"command": "y", "env": {"API_KEY": b}},
        "web": {"type": "http", "url": "https://w.test", "headers": {"Authorization": f"Bearer {tok}"}},
    }}, indent=4))
    assert main(["fix", str(tmp_path), "--apply"]) == 0
    assert a not in capsys.readouterr().out
    text = (tmp_path / ".mcp.json").read_text()
    assert '\n    "mcpServers"' in text  # the file's own indent is kept
    servers = json.loads(text)["mcpServers"]
    assert servers["one"]["env"] == {"API_KEY": "${API_KEY}"}
    assert servers["two"]["env"] == {"API_KEY": "${TWO_API_KEY}"}
    assert servers["web"]["headers"] == {"Authorization": "Bearer ${WEB_AUTHORIZATION}"}


def test_fix_mcp_only_for_files_that_expand_env_vars(tmp_path, capsys):
    """Cursor's syntax is not verified, and rewriting JSONC would drop comments: both stay manual."""
    tok = fakes.github()
    (tmp_path / ".cursor").mkdir()
    (tmp_path / ".cursor" / "mcp.json").write_text(json.dumps({"mcpServers": {"g": {"env": {"GH_TOKEN": tok}}}}))
    (tmp_path / ".mcp.json").write_text('{\n  // team servers\n  "mcpServers": {"g": {"env": {"GH_TOKEN": "%s"}}}\n}\n' % tok)
    before = (tmp_path / ".mcp.json").read_text()
    assert main(["fix", str(tmp_path), "--apply"]) == 0
    out = capsys.readouterr().out
    assert "${VAR}" not in out and "Manual steps" in out
    assert (tmp_path / ".mcp.json").read_text() == before


def test_fix_reports_unfixable_settings_as_manual(tmp_path, capsys):
    """Settings with comments can't be rewritten safely: the finding must still be listed."""
    tok = fakes.github()
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text(
        '{\n  // keep me\n  "permissions": {"allow": ["Bash(gh auth login --with-token %s)"]}\n}\n' % tok)
    assert main(["fix", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "Manual steps" in out and "settings.json" in out and "github-token" in out
    assert tok not in out


DESKTOP_CONFIG_DIRS = {  # Claude Desktop keeps its config in a different place on each OS
    "macos": "Library/Application Support/Claude",
    "windows": "AppData/Roaming/Claude",
    "linux": ".config/Claude",
}


def write_desktop_config(directory, secret):
    directory.mkdir(parents=True)
    (directory / "claude_desktop_config.json").write_text(
        json.dumps({"mcpServers": {"pay": {"command": "npx", "env": {"STRIPE_KEY": secret}}}}))


@pytest.fixture
def fake_home(tmp_path, monkeypatch):
    """A fake home directory with user-level agent config, and an unrelated current directory."""
    home, work = tmp_path / "home", tmp_path / "work"
    for d in (home / ".claude" / "projects" / "p1", home / ".cursor", home / ".codex", work):
        d.mkdir(parents=True)
    secrets = {"settings": fakes.anthropic(), "claude_json": fakes.github(), "cursor": fakes.google(),
               "codex": fakes.openai(), "desktop": fakes.stripe(), "transcript": fakes.aws(),
               "cwd": fakes.telegram()}
    (home / ".claude" / "settings.json").write_text(json.dumps(
        {"permissions": {"allow": [f"Bash(export ANTHROPIC_API_KEY={secrets['settings']} && claude)"]}}))
    (home / ".claude.json").write_text(json.dumps(
        {"projects": {"/code/app": {"mcpServers": {"gh": {"env": {"GITHUB_TOKEN": secrets["claude_json"]}}}}}}))
    (home / ".cursor" / "mcp.json").write_text(json.dumps(
        {"mcpServers": {"maps": {"env": {"GOOGLE_MAPS_KEY": secrets["cursor"]}}}}))
    (home / ".codex" / "config.toml").write_text(
        f'[mcp_servers.search]\ncommand = "npx"\nenv = {{ "SEARCH_API_KEY" = "{secrets["codex"]}" }}\n')
    (home / ".claude" / "projects" / "p1" / "session.jsonl").write_text(
        json.dumps({"type": "user", "message": f"use key {secrets['transcript']}"}) + "\n")
    (work / "AGENTS.md").write_text(f"bot token {secrets['cwd']}\n")  # --global must not scan the cwd
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))  # what Path.home() reads on Windows
    monkeypatch.delenv("APPDATA", raising=False)
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.chdir(work)
    return home, secrets


def global_findings(capsys, *extra):
    code = main(["scan", "--global", "--format", "json", "--no-git", *extra])
    raw = capsys.readouterr().out
    return code, raw, {(f["path"], f["rule"]) for f in json.loads(raw)["findings"]}


HOME_FINDINGS = {
    ("~/.claude/settings.json", "anthropic-api-key"),
    ("~/.claude.json", "github-token"),
    ("~/.cursor/mcp.json", "google-api-key"),
    ("~/.codex/config.toml", "openai-api-key"),
}


@pytest.mark.parametrize("layout", sorted(DESKTOP_CONFIG_DIRS))
def test_global_scan(fake_home, capsys, layout):
    home, secrets = fake_home
    write_desktop_config(home / DESKTOP_CONFIG_DIRS[layout], secrets["desktop"])
    code, raw, found = global_findings(capsys)
    assert code == 1
    assert found == HOME_FINDINGS | {
        (f"~/{DESKTOP_CONFIG_DIRS[layout]}/claude_desktop_config.json", "stripe-live-key")}
    for value in secrets.values():
        assert value not in raw


def test_global_scans_transcripts_only_on_request(fake_home, capsys):
    transcript = ("~/.claude/projects/p1/session.jsonl", "aws-access-key-id")
    assert global_findings(capsys)[2] == HOME_FINDINGS
    assert global_findings(capsys, "--include-transcripts")[2] == HOME_FINDINGS | {transcript}


def test_global_honours_appdata(fake_home, tmp_path, monkeypatch, capsys):
    """Windows lets APPDATA live outside the home directory."""
    _, secrets = fake_home
    write_desktop_config(tmp_path / "roaming" / "Claude", secrets["desktop"])
    monkeypatch.setenv("APPDATA", str(tmp_path / "roaming"))
    assert "stripe-live-key" in {rule for _, rule in global_findings(capsys)[2]}


def test_global_uses_ignore_file_in_home(fake_home, capsys):
    home, secrets = fake_home
    (home / IGNORE_FILE).write_text(f"{fingerprint(secrets['claude_json'])}  # my own token\n")
    assert global_findings(capsys)[2] == HOME_FINDINGS - {("~/.claude.json", "github-token")}


def test_global_takes_no_paths(fake_home, capsys):
    assert main(["scan", "--global", "."]) == 2


def test_include_transcripts_needs_global(fake_home, capsys):
    assert main(["scan", "--include-transcripts"]) == 2
    assert "--global" in capsys.readouterr().err


def test_no_color_when_not_tty(leaky_repo, capsys):
    repo, _ = leaky_repo
    main([str(repo), "--no-git"])
    assert "\033[" not in capsys.readouterr().out


def commit_all(repo, message):
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", message)
    return subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def repo_with_history(tmp_path):
    """A secret committed in .mcp.json, kept for one more commit, then deleted. One in src/ too."""
    tok, code_tok = fakes.github(), fakes.openai()
    git(tmp_path, "init", "-q")
    mcp = tmp_path / ".mcp.json"
    mcp.write_text(json.dumps({"mcpServers": {"gh": {"env": {"GITHUB_TOKEN": tok}}}}, indent=2))
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text(f'KEY = "{code_tok}"\n')
    first = commit_all(tmp_path, "add servers")
    mcp.write_text(json.dumps({"mcpServers": {"gh": {"command": "npx", "env": {"GITHUB_TOKEN": tok}}}}, indent=2))
    commit_all(tmp_path, "add command")
    mcp.write_text(json.dumps({"mcpServers": {"gh": {"command": "npx", "env": {"GITHUB_TOKEN": "${GITHUB_TOKEN}"}}}}))
    commit_all(tmp_path, "remove the token")
    return tmp_path, first, (tok, code_tok)


@pytest.mark.skipif(not HAS_GIT, reason="git not installed")
def test_history_reports_a_deleted_secret_once_with_the_commit_that_added_it(repo_with_history, capsys):
    repo, first, secrets = repo_with_history
    assert main(["scan", str(repo), "-q"]) == 0  # today's files are clean
    capsys.readouterr()

    assert main(["scan", str(repo), "--history", "--format", "json"]) == 1
    raw = capsys.readouterr().out
    findings = json.loads(raw)["findings"]
    assert [(f["path"], f["rule"], f["commit"]) for f in findings] == [(".mcp.json", "github-token", first)]
    for value in secrets:
        assert value not in raw

    assert main(["scan", str(repo), "--history"]) == 1
    out = capsys.readouterr().out
    assert f"commit {first[:7]}" in out and "ROTATE" in out


@pytest.mark.skipif(not HAS_GIT, reason="git not installed")
def test_history_respects_the_ignore_file(repo_with_history, capsys):
    repo, _, (tok, _) = repo_with_history
    (repo / IGNORE_FILE).write_text(fingerprint(tok) + "\n")
    assert main(["scan", str(repo), "--history", "-q"]) == 0


def test_history_needs_a_git_repo_and_no_global(tmp_path, capsys):
    assert main(["scan", str(tmp_path), "--history"]) == 2
    assert "not a git repository" in capsys.readouterr().err
    assert main(["scan", "--global", "--history"]) == 2
