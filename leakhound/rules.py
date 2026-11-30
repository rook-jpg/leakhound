"""Detection rules for leakhound.

A rule is a compiled regular expression plus the metadata the reporter needs.
Rules are split into three confidence bands so callers can choose how strict the
gate should be:

``high``
    A credential that is almost certainly live. Provider-issued formats with a
    fixed, unforgeable shape (AWS key IDs, GitHub tokens, private key blocks).
``medium``
    A provider format that is very likely real but occasionally shows up in
    documentation or test fixtures (generic ``sk-`` keys, JWT-shaped strings,
    credential-bearing connection URLs).
``low``
    Generic high-entropy assignments that need a human to look at them.

Every rule is plain ``re`` so the whole scanner stays dependency free and runs
identically on macOS, Windows, Kali and Android/Termux.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Optional, Pattern

HIGH = "high"
MEDIUM = "medium"
LOW = "low"

CONFIDENCE_RANK = {HIGH: 3, MEDIUM: 2, LOW: 1}
CONFIDENCE_NAMES = (HIGH, MEDIUM, LOW)


@dataclass
class Rule:
    """A single detection rule."""

    id: str
    description: str
    pattern: Pattern[str]
    confidence: str = HIGH
    tags: List[str] = field(default_factory=list)
    #: Which capture group holds the secret. ``0`` means the whole match.
    secret_group: int = 0
    #: Minimum Shannon entropy (bits per character) for a match to count.
    min_entropy: Optional[float] = None
    #: Minimum length for the extracted secret to count.
    min_length: int = 1
    #: Tie breaker when several rules report the same value in the same place.
    #: Higher wins, so a specific rule beats a broad one.
    priority: int = 0

    @property
    def rank(self) -> int:
        return CONFIDENCE_RANK[self.confidence]


def _rule(
    rule_id: str,
    description: str,
    pattern: str,
    confidence: str = HIGH,
    tags: Optional[List[str]] = None,
    secret_group: int = 0,
    min_entropy: Optional[float] = None,
    min_length: int = 1,
    flags: int = 0,
    priority: int = 0,
) -> Rule:
    return Rule(
        id=rule_id,
        description=description,
        pattern=re.compile(pattern, flags),
        confidence=confidence,
        tags=tags or [],
        secret_group=secret_group,
        min_entropy=min_entropy,
        min_length=min_length,
        priority=priority,
    )


# ---------------------------------------------------------------------------
# Cloud provider credentials
# ---------------------------------------------------------------------------

_CLOUD = [
    _rule(
        "aws-access-key-id",
        "AWS access key ID",
        r"\b(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|APKA|AROA|ASCA)[A-Z0-9]{16}\b",
        tags=["aws", "cloud"],
    ),
    _rule(
        "aws-secret-access-key",
        "AWS secret access key",
        r"""(?i)\baws_?secret_?access_?key\b\s*[:=]\s*['"]?([A-Za-z0-9/+=]{40})['"]?""",
        secret_group=1,
        min_entropy=3.0,
        tags=["aws", "cloud"],
    ),
    _rule(
        "aws-session-token",
        "AWS session token",
        r"""(?i)\baws_?session_?token\b\s*[:=]\s*['"]?([A-Za-z0-9/+=]{100,})['"]?""",
        secret_group=1,
        tags=["aws", "cloud"],
    ),
    _rule(
        "google-api-key",
        "Google API key",
        r"\bAIza[0-9A-Za-z\-_]{35}\b",
        tags=["google", "cloud"],
    ),
    _rule(
        "google-oauth-client-secret",
        "Google OAuth client secret",
        r"\bGOCSPX-[A-Za-z0-9_-]{28}\b",
        tags=["google", "oauth"],
    ),
    _rule(
        "azure-storage-account-key",
        "Azure storage account key",
        r"(?i)\bAccountKey\s*=\s*([A-Za-z0-9+/=]{60,})",
        secret_group=1,
        tags=["azure", "cloud"],
    ),
    _rule(
        "digitalocean-token",
        "DigitalOcean personal access token",
        r"\bdop_v1_[a-f0-9]{64}\b",
        tags=["digitalocean", "cloud"],
    ),
    _rule(
        "cloudflare-api-token",
        "Cloudflare API token",
        r"(?i)\bcloudflare[a-z0-9_]*\b\s*[:=]\s*['\"]?([A-Za-z0-9_-]{40})['\"]?",
        secret_group=1,
        confidence=MEDIUM,
        tags=["cloudflare", "cloud"],
    ),
]

# ---------------------------------------------------------------------------
# Source control, package registries, CI
# ---------------------------------------------------------------------------

_SCM = [
    _rule(
        "github-token",
        "GitHub token",
        r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b",
        tags=["github", "vcs"],
    ),
    _rule(
        "github-fine-grained-token",
        "GitHub fine-grained personal access token",
        r"\bgithub_pat_[A-Za-z0-9_]{60,}\b",
        tags=["github", "vcs"],
    ),
    _rule(
        "gitlab-token",
        "GitLab personal access token",
        r"\bglpat-[A-Za-z0-9_-]{20,}\b",
        tags=["gitlab", "vcs"],
    ),
    _rule(
        "npm-token",
        "npm access token",
        r"\bnpm_[A-Za-z0-9]{36}\b",
        tags=["npm", "registry"],
    ),
    _rule(
        "pypi-token",
        "PyPI upload token",
        r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}\b",
        tags=["pypi", "registry"],
    ),
    _rule(
        "sonarqube-token",
        "SonarQube token",
        r"\bsqp_[a-z0-9]{40}\b",
        confidence=MEDIUM,
        tags=["sonarqube", "ci"],
    ),
]

# ---------------------------------------------------------------------------
# Payments, messaging, SaaS
# ---------------------------------------------------------------------------

_SAAS = [
    _rule(
        "stripe-secret-key",
        "Stripe secret or restricted key",
        r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b",
        tags=["stripe", "payments"],
    ),
    _rule(
        "sendgrid-api-key",
        "SendGrid API key",
        r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b",
        tags=["sendgrid", "email"],
    ),
    _rule(
        "twilio-api-key",
        "Twilio API key",
        r"\bSK[0-9a-fA-F]{32}\b",
        confidence=MEDIUM,
        tags=["twilio", "sms"],
    ),
    _rule(
        "slack-token",
        "Slack token",
        r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b",
        tags=["slack", "messaging"],
    ),
    _rule(
        "slack-webhook",
        "Slack incoming webhook URL",
        r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+",
        tags=["slack", "messaging"],
    ),
    _rule(
        "discord-webhook",
        "Discord webhook URL",
        r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+",
        tags=["discord", "messaging"],
    ),
    _rule(
        "discord-bot-token",
        "Discord bot token",
        r"\b[MNO][A-Za-z0-9_-]{23,25}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,39}\b",
        confidence=MEDIUM,
        tags=["discord", "messaging"],
    ),
    _rule(
        "telegram-bot-token",
        "Telegram bot token",
        r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b",
        tags=["telegram", "messaging"],
    ),
    _rule(
        "openai-api-key",
        "OpenAI API key",
        r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b",
        confidence=MEDIUM,
        tags=["openai", "ai"],
    ),
    _rule(
        "anthropic-api-key",
        "Anthropic API key",
        r"\bsk-ant-[A-Za-z0-9_-]{20,}\b",
        tags=["anthropic", "ai"],
    ),
    _rule(
        "huggingface-token",
        "Hugging Face access token",
        r"\bhf_[A-Za-z0-9]{34,}\b",
        tags=["huggingface", "ai"],
    ),
    _rule(
        "hashicorp-vault-token",
        "HashiCorp Vault token",
        r"\bhvs\.[A-Za-z0-9_-]{20,}\b",
        tags=["vault", "secrets"],
    ),
    _rule(
        "heroku-api-key",
        "Heroku API key",
        r"(?i)\bheroku[a-z0-9_]*\b\s*[:=]\s*['\"]?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})['\"]?",
        secret_group=1,
        confidence=MEDIUM,
        tags=["heroku", "cloud"],
    ),
]

# ---------------------------------------------------------------------------
# Key material and tokens
# ---------------------------------------------------------------------------

_KEYS = [
    _rule(
        "private-key-block",
        "Private key block",
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----",
        tags=["key-material"],
    ),
    _rule(
        "pgp-private-key-block",
        "PGP private key block",
        r"-----BEGIN PGP " r"PRIVATE KEY BLOCK-----",
        tags=["key-material"],
    ),
    _rule(
        "jwt",
        "JSON Web Token",
        r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
        confidence=MEDIUM,
        tags=["token"],
    ),
    _rule(
        "basic-auth-url",
        "Credentials embedded in a URL",
        r"\b[a-z][a-z0-9+.-]{1,15}://[^\s/:@]+:([^\s/@]{6,})@[^\s/]+",
        secret_group=1,
        confidence=MEDIUM,
        min_entropy=2.5,
        tags=["credentials"],
    ),
    _rule(
        "database-url-with-password",
        "Database connection string with a password",
        r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql)://[^\s:@/]+:([^\s@/]{3,})@",
        secret_group=1,
        confidence=MEDIUM,
        tags=["database", "credentials"],
        priority=10,
    ),
]

# ---------------------------------------------------------------------------
# Generic, entropy gated
# ---------------------------------------------------------------------------

_GENERIC = [
    _rule(
        "generic-secret-assignment",
        "Hardcoded credential assignment",
        r"""(?ix)
        \b(?: api[_-]?key | apikey | secret[_-]?key | secret | token | auth[_-]?token
            | access[_-]?token | refresh[_-]?token | client[_-]?secret | app[_-]?secret
            | password | passwd | pwd | private[_-]?key | master[_-]?key
            | encryption[_-]?key | signing[_-]?key )
        \b \s* [:=] \s*
        ['"]([^'"\s]{8,})['"]
        """,
        secret_group=1,
        confidence=LOW,
        min_entropy=3.0,
        tags=["generic"],
    ),
    _rule(
        "generic-secret-assignment-unquoted",
        "Hardcoded credential assignment",
        r"""(?ix)
        ^\s*(?: export \s+)?
        (?: [A-Z0-9_]*(?:API[_-]?KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE[_-]?KEY)[A-Z0-9_]* )
        \s* = \s*
        (?=[A-Za-z0-9_+/=~:@-]*[0-9])
        ([A-Za-z0-9_+/=~:@-]{8,})
        """,
        secret_group=1,
        confidence=LOW,
        min_entropy=3.0,
        tags=["generic", "env"],
    ),
]

# ---------------------------------------------------------------------------
# File level rules: sensitive filenames that should never be committed
# ---------------------------------------------------------------------------

FILE_RULES = [
    _rule(
        "file-dotenv",
        "Environment file committed",
        r"^\.env(?:\.[A-Za-z0-9_-]+)?$",
        tags=["env", "config"],
    ),
    _rule(
        "file-ssh-private-key",
        "SSH private key committed",
        r"^id_(?:rsa|dsa|ecdsa|ed25519)$",
        tags=["key-material", "ssh"],
    ),
    _rule(
        "file-pkcs12-bundle",
        "PKCS#12 / PFX bundle committed",
        r"\.(?:p12|pfx)$",
        tags=["key-material"],
    ),
    _rule(
        "file-netrc",
        "Credential store file committed",
        r"^(?:\.netrc|\.git-credentials|\.npmrc|\.pypirc|\.docker/config\.json)$",
        confidence=MEDIUM,
        tags=["credentials"],
    ),
    _rule(
        "file-service-account",
        "Service account credentials file committed",
        r"^(?:credentials|service[-_]account)(?:[.\w-]*)\.json$",
        confidence=MEDIUM,
        tags=["cloud", "credentials"],
    ),
]

#: Filenames that look like the rules above but are intended to be committed.
SAFE_FILENAMES = {
    ".env.example",
    ".env.sample",
    ".env.template",
    ".env.dist",
    ".env.dist.example",
}

ALL_RULES: List[Rule] = _CLOUD + _SCM + _SAAS + _KEYS + _GENERIC
RULE_BY_ID = {rule.id: rule for rule in ALL_RULES}
FILE_RULE_BY_ID = {rule.id: rule for rule in FILE_RULES}


def rules_at_or_above(confidence: str) -> List[Rule]:
    """Return every rule at or above ``confidence``."""
    floor = CONFIDENCE_RANK[confidence]
    return [rule for rule in ALL_RULES if rule.rank >= floor]


def describe_rules() -> List[str]:
    """Human readable rule listing, one line per rule."""
    lines = []
    for rule in ALL_RULES:
        lines.append(f"{rule.id:<34} {rule.confidence:<6} {rule.description}")
    for rule in FILE_RULES:
        lines.append(f"{rule.id:<34} {rule.confidence:<6} {rule.description} (filename)")
    return lines
