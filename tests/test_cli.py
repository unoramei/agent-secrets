import json
import os
import re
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


def test_no_color_when_not_tty(leaky_repo, capsys):
    repo, _ = leaky_repo
    main([str(repo), "--no-git"])
    assert "\033[" not in capsys.readouterr().out
