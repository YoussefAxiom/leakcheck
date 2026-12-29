"""Detection rules.

Two kinds of rule:
  * pattern rules - a compiled regex with a name and a severity;
  * entropy rules - a high-entropy string assigned to a suspicious variable name,
    which catches credentials that have no recognisable prefix.

Every rule must be cheap: this runs on every commit, so the whole scan is a
single pass over each file.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from typing import Iterable, Pattern


@dataclass(frozen=True)
class PatternRule:
    id: str
    description: str
    pattern: Pattern[str]
    severity: str = "high"  # high | medium | low
    secret_group: int = 0   # which capture group holds the secret itself


@dataclass
class Finding:
    rule_id: str
    description: str
    severity: str
    path: str
    line: int
    column: int
    match: str        # redacted
    entropy: float | None = None
    fingerprint: str = ""  # stable id for allowlisting

    def as_dict(self) -> dict[str, object]:
        return {
            "rule": self.rule_id,
            "description": self.description,
            "severity": self.severity,
            "path": self.path,
            "line": self.line,
            "column": self.column,
            "match": self.match,
            "entropy": round(self.entropy, 2) if self.entropy is not None else None,
            "fingerprint": self.fingerprint,
        }


PATTERN_RULES: tuple[PatternRule, ...] = (
    PatternRule(
        "aws-access-key-id",
        "AWS access key id",
        re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
        "high",
        0,
    ),
    PatternRule(
        "aws-secret-access-key",
        "AWS secret access key",
        re.compile(r"(?i)aws_?secret_?access_?key['\"]?\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})"),
        "high",
        1,
    ),
    PatternRule(
        "github-token",
        "GitHub token",
        re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,255})\b"),
        "high",
        1,
    ),
    PatternRule(
        "slack-token",
        "Slack token",
        re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b"),
        "high",
        1,
    ),
    PatternRule(
        "google-api-key",
        "Google API key",
        re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b"),
        "high",
        1,
    ),
    PatternRule(
        "stripe-live-key",
        "Stripe live secret key",
        re.compile(r"\b(sk_live_[0-9A-Za-z]{16,})\b"),
        "high",
        1,
    ),
    PatternRule(
        "private-key-block",
        "Private key block",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
        "high",
        0,
    ),
    PatternRule(
        "jwt",
        "JSON Web Token",
        re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"),
        "medium",
        1,
    ),
    PatternRule(
        "database-url-with-password",
        "Database URL containing a password",
        re.compile(r"\b((?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis)://[^:\s'\"]+:[^@\s'\"]{6,}@[^\s'\"]+)"),
        "high",
        1,
    ),
)

# Variable names that suggest the value next to them is a credential.
SUSPICIOUS_NAME = re.compile(
    r"(?i)\b(api[_-]?key|secret|token|passwd|password|client[_-]?secret|private[_-]?key|auth[_-]?token)\b"
)
ASSIGNMENT = re.compile(r"(?P<name>[A-Za-z_][A-Za-z0-9_.\-]{0,60})\s*[:=]\s*['\"]?(?P<value>[A-Za-z0-9/+_\-=]{16,})['\"]?")

# Values that look like a secret but are obviously placeholders.
PLACEHOLDER = re.compile(
    r"(?i)^(x{4,}|\*{4,}|\.{3,}|<.*>|\$\{.*\}|%\(.*\)s|changeme|change_me|placeholder|example|dummy|"
    r"your[_-]?(api[_-]?)?key|test|fake|sample|redacted|todo)$"
)

MIN_ENTROPY = 4.0
MIN_LENGTH = 20


def shannon_entropy(text: str) -> float:
    """Bits of entropy per character. Random keys land around 4.5-6.0."""
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(text)
    return -sum((n / length) * math.log2(n / length) for n in counts.values())


def is_placeholder(value: str) -> bool:
    return bool(PLACEHOLDER.match(value.strip()))


def redact(secret: str, keep: int = 4) -> str:
    """Show enough to recognise the finding, never enough to use it."""
    if len(secret) <= keep * 2:
        return "*" * len(secret)
    return f"{secret[:keep]}{'*' * (len(secret) - keep * 2)}{secret[-keep:]}"


def fingerprint(path: str, rule_id: str, secret: str) -> str:
    import hashlib

    digest = hashlib.sha256(f"{path}:{rule_id}:{secret}".encode("utf-8")).hexdigest()
    return digest[:16]


def scan_line(line: str, path: str, line_number: int) -> Iterable[Finding]:
    """Yield every finding in one line, without leaking the secret itself."""
    for rule in PATTERN_RULES:
        for match in rule.pattern.finditer(line):
            secret = match.group(rule.secret_group) if rule.secret_group else match.group(0)
            if not secret or is_placeholder(secret):
                continue
            yield Finding(
                rule_id=rule.id,
                description=rule.description,
                severity=rule.severity,
                path=path,
                line=line_number,
                column=match.start() + 1,
                match=redact(secret),
                fingerprint=fingerprint(path, rule.id, secret),
            )

    for match in ASSIGNMENT.finditer(line):
        name = match.group("name")
        value = match.group("value")
        if not SUSPICIOUS_NAME.search(name):
            continue
        if len(value) < MIN_LENGTH or is_placeholder(value):
            continue
        entropy = shannon_entropy(value)
        if entropy < MIN_ENTROPY:
            continue
        yield Finding(
            rule_id="high-entropy-secret",
            description=f"high-entropy value assigned to '{name}'",
            severity="medium",
            path=path,
            line=line_number,
            column=match.start("value") + 1,
            match=redact(value),
            entropy=entropy,
            fingerprint=fingerprint(path, "high-entropy-secret", value),
        )
