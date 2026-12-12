import pytest

import fakes
from agent_secrets.rules import find_secrets, is_placeholder, is_secret_key, literal_secret_value


def ids(text):
    return [(rule.id, secret) for rule, secret, _s, _e in find_secrets(text)]


@pytest.mark.parametrize("make,rule_id", [
    (fakes.anthropic, "anthropic-api-key"),
    (fakes.openai, "openai-api-key"),
    (fakes.github, "github-token"),
    (fakes.aws, "aws-access-key-id"),
    (fakes.google, "google-api-key"),
    (fakes.stripe, "stripe-live-key"),
    (fakes.telegram, "telegram-bot-token"),
])
def test_provider_keys(make, rule_id):
    secret = make()
    assert ids(f"curl -s https://api.test/x -d key={secret}") == [(rule_id, secret)]


def test_private_key_block():
    assert ids("-----BEGIN OPENSSH " + "PRIVATE KEY-----")[0][0] == "private-key"


def test_auth_header():
    token = fakes.generic(32)
    assert ids(f'curl -H "Authorization: Bearer {token}" https://api.test') == [("auth-header", token)]


def test_url_credentials():
    pw = fakes.password()
    assert ids(f"psql postgres://admin:{pw}@db.internal:5432/app") == [("url-credentials", pw)]


def test_cli_flag():
    pw = fakes.password()
    assert ids(f"deploy --password={pw} --verbose") == [("cli-secret-flag", pw)]


def test_env_assignment():
    tok = fakes.generic()
    assert ids(f"export MY_SERVICE_TOKEN={tok} && npm test") == [("env-assignment", tok)]


def test_specific_rule_wins_over_generic():
    key = fakes.anthropic()
    # env-assignment would also match; only the specific rule must be reported
    assert ids(f"ANTHROPIC_API_KEY={key} claude") == [("anthropic-api-key", key)]


@pytest.mark.parametrize("text", [
    "export ANTHROPIC_API_KEY=${ANTHROPIC_API_KEY}",
    "export OPENAI_API_KEY=$OPENAI_API_KEY",
    "API_TOKEN=your-token-here",
    'curl -H "Authorization: Bearer <YOUR_TOKEN>"',
    "postgres://user:${DB_PASSWORD}@localhost/app",
    "sk-ant-api03-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    "npm test -- --token=changeme123",
    "Bash(npm run test:*)",
    "Bash(git push origin main)",
])
def test_no_false_positives(text):
    assert ids(text) == []


@pytest.mark.parametrize("value,expected", [
    ("${GITHUB_TOKEN}", True), ("<api-key>", True), ("xxxxxxxx", True),
    ("op://vault/item/field", True), ("{{ secrets.KEY }}", True), ("0000000000", True),
    ("Pq9aZ8xY7wV6", False),
])
def test_is_placeholder(value, expected):
    assert is_placeholder(value) is expected


@pytest.mark.parametrize("key,expected", [
    ("GITHUB_PERSONAL_ACCESS_TOKEN", True), ("apiKey", True), ("x-api-key", True),
    ("Authorization", True), ("password", True), ("clientSecret", True),
    ("max_tokens", False), ("tokenizer", False), ("command", False), ("authType", False),
])
def test_is_secret_key(key, expected):
    assert is_secret_key(key) is expected


def test_literal_secret_value():
    tok = fakes.generic()
    assert literal_secret_value(f"Bearer {tok}") == tok
    assert literal_secret_value("${TOKEN}") == ""
    assert literal_secret_value("https://example.org/auth") == ""
    assert literal_secret_value("100000000") == ""
    assert literal_secret_value("enabled") == ""
