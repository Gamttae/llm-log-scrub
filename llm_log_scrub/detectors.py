"""Detection rules for secrets and personal data found in LLM prompt/trace logs.

Every rule is a regular expression plus an optional validator. Rules are ranked by
``priority`` (lower runs first) so that a specific pattern claims its span before a
generic one can swallow it: an Anthropic key is reported once, as ``ANTHROPIC_KEY``,
instead of also matching the broader ``sk-`` rule, and the userinfo of a URL is not
reported a second time as an email address.
"""

from __future__ import annotations

import ipaddress
import re
from bisect import bisect_right, insort
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Sequence, Tuple

# ---------------------------------------------------------------------------
# validators
# ---------------------------------------------------------------------------


def _valid_ipv4(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return True


def _valid_ipv6(value: str) -> bool:
    try:
        ipaddress.IPv6Address(value)
    except ValueError:
        return False
    return True


def _valid_phone(value: str) -> bool:
    """Reject dates, versions and short fragments that only look like a number."""
    digits = sum(1 for char in value if char.isdigit())
    if not 9 <= digits <= 15:
        return False
    if not any(char in "-.() " for char in value):
        return False
    # A date such as 2026-12-07 has eight digits, a version such as 1.2.3.4 has four.
    return not re.fullmatch(r"\d{4}[-./]\d{1,2}[-./]\d{1,2}", value.strip())


# ---------------------------------------------------------------------------
# rules
# ---------------------------------------------------------------------------


@dataclass
class Rule:
    """One detector: a regex, an optional value check, and a display label."""

    name: str
    label: str
    pattern: str
    group: int = 0
    flags: int = 0
    priority: int = 50
    validate: Optional[Callable[[str], bool]] = None
    description: str = ""

    def __post_init__(self) -> None:
        self.regex = re.compile(self.pattern, self.flags)

    def __repr__(self) -> str:  # keeps tracebacks short
        return "Rule(name=%r, label=%r)" % (self.name, self.label)


# Priority bands (lower runs first):
#   0  multi-line blocks (PEM)
#   5  self-describing tokens (JWT)
#   10 URL userinfo, bearer headers, named API-key headers, custom --pattern
#   20-30 provider keys
#   35-40 assignment-style secrets (aws_secret_access_key, password=...)
#   50-60 personal data (email, IP, phone)


BUILTIN_RULES: List[Rule] = [
    Rule(
        name="private_key",
        label="PRIVATE_KEY",
        pattern=r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        priority=0,
        description="PEM private key block (RSA, EC, OPENSSH, PGP, generic)",
    ),
    Rule(
        name="jwt",
        label="JWT",
        pattern=r"\beyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}",
        priority=5,
        description="JSON Web Token (three base64url segments starting eyJ)",
    ),
    Rule(
        name="url_credentials",
        label="URL_CREDENTIALS",
        pattern=r"(?<=://)[^/\s:@]{1,64}:[^/\s/@]{1,64}(?=@)",
        priority=10,
        description="user:password inside a URL such as https://user:pass@host",
    ),
    Rule(
        name="bearer_token",
        label="BEARER_TOKEN",
        pattern=r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]{8,}=*",
        priority=11,
        description="Authorization: Bearer <token>",
    ),
    Rule(
        name="api_key_header",
        label="API_KEY",
        pattern=r"(?i)\b(?:x-api-key|api-key|x-auth-token)\b\s*:\s*[A-Za-z0-9\-._~+/]{8,}=*",
        priority=12,
        description="x-api-key / api-key header line",
    ),
    Rule(
        name="openai_key",
        label="OPENAI_KEY",
        pattern=r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}",
        priority=20,
        description="OpenAI API key (sk-, sk-proj-, sk-svcacct-)",
    ),
    Rule(
        name="anthropic_key",
        label="ANTHROPIC_KEY",
        pattern=r"\bsk-ant-[A-Za-z0-9_\-]{20,}",
        priority=19,
        description="Anthropic API key (sk-ant-)",
    ),
    Rule(
        name="github_token",
        label="GITHUB_TOKEN",
        pattern=r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b",
        priority=21,
        description="GitHub personal, OAuth, app and fine-grained tokens",
    ),
    Rule(
        name="aws_access_key",
        label="AWS_ACCESS_KEY",
        pattern=r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b",
        priority=22,
        description="AWS access key ID",
    ),
    Rule(
        name="slack_token",
        label="SLACK_TOKEN",
        pattern=r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b",
        priority=23,
        description="Slack bot, user, app and refresh tokens",
    ),
    Rule(
        name="slack_webhook",
        label="SLACK_WEBHOOK",
        pattern=r"https://hooks\.slack\.com/services/[A-Za-z0-9/_\-]{20,}",
        priority=24,
        description="Slack incoming webhook URL",
    ),
    Rule(
        name="stripe_key",
        label="STRIPE_KEY",
        pattern=r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b",
        priority=25,
        description="Stripe secret or restricted key",
    ),
    Rule(
        name="google_api_key",
        label="GOOGLE_API_KEY",
        pattern=r"\bAIza[0-9A-Za-z_\-]{35}\b",
        priority=26,
        description="Google API key",
    ),
    Rule(
        name="aws_secret_key",
        label="AWS_SECRET_KEY",
        pattern=r"(?i)\b(?:aws_secret_access_key|secret_access_key)\b[\"']?\s*[:=]\s*[\"']?"
        r"([A-Za-z0-9/+=]{40})",
        group=1,
        priority=35,
        description="aws_secret_access_key = <40 characters>",
    ),
    Rule(
        name="generic_secret",
        label="SECRET",
        pattern=r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?key|client[_-]?secret|"
        r"access[_-]?token|auth[_-]?token|refresh[_-]?token|password|passwd|pwd)\b"
        r"[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9\-._~+/=]{8,})",
        group=1,
        priority=40,
        description="key=value / key: value assignments for common secret names",
    ),
    Rule(
        name="email",
        label="EMAIL",
        pattern=r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}\b",
        priority=50,
        description="Email address",
    ),
    Rule(
        name="ipv6",
        label="IPV6",
        pattern=r"(?<![\w:.])(?:[0-9A-Fa-f:]{2,45})(?![\w:.])",
        priority=55,
        validate=_valid_ipv6,
        description="IPv6 address (validated with ipaddress)",
    ),
    Rule(
        name="ipv4",
        label="IPV4",
        pattern=r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.])",
        priority=56,
        validate=_valid_ipv4,
        description="IPv4 address (validated with ipaddress)",
    ),
    Rule(
        name="phone",
        label="PHONE",
        pattern=r"(?<![\w.+])(?:\+?\d{1,3}[ .-]?)?(?:\(\d{1,4}\)[ .-]?)?"
        r"(?:\d{2,5}[ .-]\d{3,4}[ .-]\d{3,4}|\d{3,4}[ .-]\d{3,4})(?!\w|\.\d)",
        priority=60,
        validate=_valid_phone,
        description="Phone number with separators (9-15 digits)",
    ),
]

RULE_BY_NAME: Dict[str, Rule] = {rule.name: rule for rule in BUILTIN_RULES}

# Short names people reach for on the command line.  ``--only api_key`` is easier to
# remember (and to type in a README) than ``--only api_key_header``.
RULE_ALIASES: Dict[str, str] = {
    "api_key": "api_key_header",
}


def _canonical_names(names: Sequence[str]) -> set:
    """Resolve rule names, labels and aliases to canonical rule names."""
    lookup = {}
    for rule in BUILTIN_RULES:
        lookup[rule.name] = rule.name
        lookup[rule.label.lower()] = rule.name
    lookup.update(RULE_ALIASES)
    resolved = set()
    for raw in names:
        key = raw.strip().lower()
        if key:
            resolved.add(lookup.get(key, key))
    return resolved


_LABEL_RE = re.compile(r"[^A-Z0-9]+")


def label_from_name(name: str) -> str:
    """Turn a user supplied rule name into an upper case token label."""
    label = _LABEL_RE.sub("_", name.upper()).strip("_")
    if not label:
        raise ValueError(
            "custom pattern needs a name, for example --pattern EMPLOYEE_ID=EMP-\\d{5}"
        )
    if label[0].isdigit():
        label = "X_" + label
    return label


def make_custom_rule(spec: str) -> Rule:
    """Parse ``NAME=REGEX`` (optionally ``NAME=REGEX#group``) into a rule."""
    if "=" not in spec:
        raise ValueError(
            "custom pattern must look like NAME=REGEX, got %r" % (spec,)
        )
    name, _, pattern = spec.partition("=")
    name = name.strip()
    if not pattern:
        raise ValueError("custom pattern %r has an empty regex" % (name or spec,))
    label = label_from_name(name)
    try:
        re.compile(pattern)
    except re.error as exc:
        raise ValueError(
            "custom pattern %r is not a valid regex: %s" % (name.strip(), exc)
        ) from None
    return Rule(
        name=label.lower(),
        label=label,
        pattern=pattern,
        priority=10,
        description="custom pattern from --pattern",
    )


def select_rules(
    disabled: Sequence[str] = (),
    only: Sequence[str] = (),
    custom: Sequence[str] = (),
) -> List[Rule]:
    """Return the rules to run, honouring --disable / --only / --pattern."""
    disabled_names = _canonical_names(disabled)
    only_names = _canonical_names(only)
    rules: List[Rule] = []
    for rule in BUILTIN_RULES:
        if rule.name in disabled_names:
            continue
        if only_names and rule.name not in only_names:
            continue
        rules.append(rule)
    for spec in custom:
        rules.append(make_custom_rule(spec))
    if not rules:
        raise ValueError("no detection rules left after --disable/--only selection")
    return rules


def check_rule_names(names: Sequence[str]) -> List[str]:
    """Return the names in ``names`` that do not exist (for friendly errors)."""
    known = set(rule.name for rule in BUILTIN_RULES)
    known.update(rule.label.lower() for rule in BUILTIN_RULES)
    known.update(RULE_ALIASES)
    return [
        name
        for name in names
        if name.strip() and name.strip().lower() not in known
    ]


# ---------------------------------------------------------------------------
# matching
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Match:
    rule: str
    label: str
    start: int
    end: int
    value: str


class _Spans:
    """Sorted, non-overlapping interval set used to reserve claimed text."""

    __slots__ = ("spans",)

    def __init__(self) -> None:
        self.spans: List[Tuple[int, int]] = []

    def overlaps(self, start: int, end: int) -> bool:
        index = bisect_right(self.spans, (start, end))
        if index and self.spans[index - 1][1] > start:
            return True
        if index < len(self.spans) and self.spans[index][0] < end:
            return True
        return False

    def add(self, start: int, end: int) -> None:
        insort(self.spans, (start, end))


def find_matches(text: str, rules: Sequence[Rule]) -> List[Match]:
    """Find every sensitive span in ``text`` once, most specific rule first."""
    claimed = _Spans()
    matches: List[Match] = []
    if not text:
        return matches
    for rule in sorted(rules, key=lambda item: item.priority):
        for found in rule.regex.finditer(text):
            start, end = found.span(rule.group)
            if start < 0 or end <= start:
                continue
            value = found.group(rule.group)
            if rule.validate is not None and not rule.validate(value):
                continue
            if claimed.overlaps(start, end):
                continue
            claimed.add(start, end)
            matches.append(Match(rule.name, rule.label, start, end, value))
    matches.sort(key=lambda item: (item.start, item.end))
    return matches
