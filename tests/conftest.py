import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))  # make `import fakes` work

import fakes  # noqa: E402

HAS_GIT = shutil.which("git") is not None


def git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)


@pytest.fixture
def leaky_repo(tmp_path: Path):
    """A small project with secrets in typical agent-file places."""
    secrets = {
        "anthropic": fakes.anthropic(),
        "bearer": fakes.generic(32),
        "github": fakes.github(),
        "mcp_literal": fakes.generic(28),
        "db_pw": fakes.password(),
        "source_code": fakes.openai(),
    }
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.local.json").write_text(json.dumps({
        "permissions": {
            "allow": [
                "Bash(npm run test:*)",
                f"Bash(export ANTHROPIC_API_KEY={secrets['anthropic']} && npm run e2e)",
                f'Bash(curl -H "Authorization: Bearer {secrets["bearer"]}" https://api.test/v1)',
            ],
            "deny": [],
        }
    }, indent=2))
    (tmp_path / ".mcp.json").write_text(json.dumps({
        "mcpServers": {
            "github": {"command": "npx", "args": ["-y", "server-github"],
                       "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": secrets["github"]}},
            "internal": {"type": "http", "url": "https://mcp.internal.test",
                         "headers": {"X-Api-Key": secrets["mcp_literal"]}},
            "clean": {"command": "npx", "env": {"API_TOKEN": "${API_TOKEN}"}},
        }
    }, indent=2))
    (tmp_path / "AGENTS.md").write_text(
        "# Agents\n\nRun migrations with:\n\n"
        f"    psql postgres://admin:{secrets['db_pw']}@db.internal/app\n"
    )
    # Not an agent file: must NOT be scanned
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text(f'KEY = "{secrets["source_code"]}"\n')
    return tmp_path, secrets
