"""Secret detection rules.

Rules are checked in order. Provider-specific rules come first so that a
generic rule (e.g. ``env-assignment``) never reports a secret that a more
specific rule already identified.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterator, List, Tuple


@dataclass(frozen=True)
class Rule:
    id: str
    description: str
    regex: "re.Pattern[str]"
    group: int = 0  # regex group that holds the secret itself


def _r(pattern: str, flags: int = 0) -> "re.Pattern[str]":
    return re.compile(pattern, flags)


RULES: Tuple[Rule, ...] = (
    # --- Provider-specific (high confidence) --------------------------------
    Rule("anthropic-api-key", "Anthropic API key",
         _r(r"\bsk-ant-(?:api|admin|sid)\d{2}-[A-Za-z0-9_\-]{20,}")),
    Rule("openai-api-key", "OpenAI API key",
         _r(r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{20,}"
            r"|\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b")),
    Rule("github-token", "GitHub token",
         _r(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b"
            r"|\bgithub_pat_[A-Za-z0-9_]{50,}\b")),
    Rule("gitlab-token", "GitLab personal access token",
         _r(r"\bglpat-[A-Za-z0-9_\-]{20,}\b")),
    Rule("aws-access-key-id", "AWS access key ID",
         _r(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    Rule("google-api-key", "Google API key",
         _r(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    Rule("slack-token", "Slack token",
         _r(r"\bxox[abposr]-[A-Za-z0-9\-]{10,}")),
    Rule("stripe-live-key", "Stripe live secret key",
         _r(r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b")),
    Rule("huggingface-token", "Hugging Face token",
         _r(r"\bhf_[A-Za-z0-9]{30,}\b")),
    Rule("npm-token", "npm access token",
         _r(r"\bnpm_[A-Za-z0-9]{36}\b")),
    Rule("groq-api-key", "Groq API key",
         _r(r"\bgsk_[A-Za-z0-9]{40,}\b")),
    Rule("telegram-bot-token", "Telegram bot token",
         _r(r"\b\d{8,10}:AA[A-Za-z0-9_\-]{33}\b")),
    Rule("private-key", "Private key block",
         _r(r"-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----")),
    # --- Generic (context-based) ---------------------------------------------
    Rule("auth-header", "Credential in an Authorization header",
         _r(r"(?i)\bauthorization\s*:\s*(?:bearer|token|basic)\s+([A-Za-z0-9_\-.=+/~]{12,})"), 1),
    Rule("url-credentials", "Password embedded in a URL",
         _r(r"\b[a-zA-Z][a-zA-Z0-9+\-.]*://[^\s:/@'\"]+:([^\s@/'\"]{3,})@"), 1),
    Rule("cli-secret-flag", "Secret passed as a command-line flag",
         _r(r"(?i)(?<![\w-])--(?:password|passwd|token|api-key|apikey|access-token|secret|client-secret)"
            r"(?:=|\s+)['\"]?([^\s'\"]{6,})"), 1),
    Rule("env-assignment", "Secret assigned to an environment variable",
         _r(r"\b[A-Z][A-Z0-9_]*(?:API_KEY|APIKEY|TOKEN|SECRET|PASSWORD|PASSWD|PRIVATE_KEY|ACCESS_KEY|SECRET_KEY)"
            r"\s*=\s*['\"]?([^\s'\"$;&|)]{8,})"), 1),
)

RULES_BY_ID = {rule.id: rule for rule in RULES}

# Rule used for literal values under secret-looking keys in JSON/TOML configs.
KEY_VALUE_RULE = Rule("config-secret-value", "Literal secret under a secret-looking config key",
                      _r(r"(?!)"))

_PLACEHOLDER_MARKERS = (
    "your", "example", "placeholder", "changeme", "change_me", "redacted", "dummy",
    "xxxx", "****", "....", "<", ">", "${", "$(", "{{", "op://", "env:",
    "here", "insert", "replace", "fake", "sample",
)


def is_placeholder(value: str) -> bool:
    """True if a value is obviously not a real secret (env refs, templates, xxxx)."""
    s = value.strip().strip("'\"")
    if not s:
        return True
    if s.startswith("$") or (s.startswith("%") and s.endswith("%")):
        return True
    low = s.lower()
    if any(marker in low for marker in _PLACEHOLDER_MARKERS):
        return True
    if len(set(s)) <= 3:  # aaaa, 0000, -_-_
        return True
    return False


def find_secrets(text: str) -> Iterator[Tuple[Rule, str, int, int]]:
    """Yield ``(rule, secret, start, end)`` for every secret found in ``text``.

    Matches that overlap an earlier (more specific) match are skipped.
    """
    taken: List[Tuple[int, int]] = []
    for rule in RULES:
        for match in rule.regex.finditer(text):
            secret = match.group(rule.group)
            if secret is None:
                continue
            start, end = match.span(rule.group)
            if any(start < t_end and t_start < end for t_start, t_end in taken):
                continue
            if rule.id != "private-key" and is_placeholder(secret):
                continue
            taken.append((start, end))
            yield rule, secret, start, end


_SECRET_KEY_RE = re.compile(
    r"(?:^|_)(?:api_?key|apikey|access_?key|secret(?:_key)?|client_secret|token|access_token|auth_token"
    r"|bearer|password|passwd|pwd|credentials?|authorization|private_key)(?:$|_)"
)


def normalize_key(key: str) -> str:
    """camelCase / kebab-case / UPPER -> snake_case."""
    key = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", key)
    return key.replace("-", "_").replace(".", "_").lower()


def is_secret_key(key: str) -> bool:
    return bool(_SECRET_KEY_RE.search(normalize_key(key)))


def literal_secret_value(value: str) -> str:
    """Return the secret part of a config value under a secret-looking key, or ''."""
    parts = value.split()
    if not parts or len(parts) > 3:  # empty or prose
        return ""
    candidate = parts[-1].strip("'\"")  # "Bearer abc" -> "abc"
    if len(candidate) < 8 or is_placeholder(candidate):
        return ""
    low = candidate.lower()
    if low.startswith(("http://", "https://", "/", "./", "../", "~")):
        return ""
    if candidate.isdigit():
        return ""
    has_digit = any(c.isdigit() for c in candidate)
    if not has_digit and len(candidate) < 20:
        return ""
    return candidate
