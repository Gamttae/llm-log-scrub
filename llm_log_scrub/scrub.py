"""Turn detected spans into redaction tokens or deterministic pseudonyms."""

from __future__ import annotations

import hashlib
import ipaddress
import re
from bisect import bisect_right
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .detectors import Rule, find_matches

MODE_REDACT = "redact"
MODE_PSEUDONYMIZE = "pseudonymize"

STYLE_NUMBERED = "numbered"
STYLE_TYPED = "typed"

MODES = (MODE_REDACT, MODE_PSEUDONYMIZE)
STYLES = (STYLE_NUMBERED, STYLE_TYPED)


@dataclass
class Finding:
    """One replaced span, with enough position information to fix the source."""

    label: str
    rule: str
    source: str = ""
    line: Optional[int] = None
    column: Optional[int] = None
    path: Optional[str] = None
    length: int = 0
    digest: str = ""

    def as_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "line": self.line,
            "column": self.column,
            "path": self.path,
            "type": self.label,
            "rule": self.rule,
            "length": self.length,
            "sha256_8": self.digest,
        }


def value_digest(value: str) -> str:
    """Short, non-reversible fingerprint so rows can be correlated by eye."""
    return hashlib.sha256(value.encode("utf-8", "surrogateescape")).hexdigest()[:8]


def _identity(label: str, value: str) -> str:
    """Normalise a matched value so formatting variants share one token."""
    if label == "EMAIL":
        return value.strip().lower()
    if label == "PHONE":
        return "".join(char for char in value if char.isdigit())
    if label == "IPV6":
        try:
            return str(ipaddress.IPv6Address(value))
        except ValueError:
            return value.lower()
    return value


class TokenFactory:
    """Allocates replacement tokens, keeping one token per entity."""

    def __init__(self, mode: str = MODE_REDACT, style: str = STYLE_NUMBERED, salt: str = ""):
        if mode not in MODES:
            raise ValueError("mode must be one of %s" % (", ".join(MODES),))
        if style not in STYLES:
            raise ValueError("style must be one of %s" % (", ".join(STYLES),))
        self.mode = mode
        self.style = style
        self.salt = salt
        self._counters: Dict[str, int] = {}
        self._numbered: Dict[Tuple[str, str], str] = {}
        self._pseudonyms: Dict[str, str] = {}
        self._bound: Dict[str, str] = {}

    def token(self, label: str, value: str) -> str:
        identity = _identity(label, value)
        if self.mode == MODE_REDACT:
            return self._redacted(label, identity)
        return self._pseudonym(label, identity)

    def _redacted(self, label: str, identity: str) -> str:
        if self.style == STYLE_TYPED:
            return "[REDACTED:%s]" % label
        key = (label, identity)
        token = self._numbered.get(key)
        if token is None:
            count = self._counters.get(label, 0) + 1
            self._counters[label] = count
            token = "[%s_%d]" % (label, count)
            self._numbered[key] = token
        return token

    def _pseudonym(self, label: str, identity: str) -> str:
        material = "%s\x00%s\x00%s" % (self.salt, label, identity)
        digest = hashlib.sha256(material.encode("utf-8", "surrogateescape")).hexdigest()
        # 4 hex characters is plenty for a conversation, but extend on collision so
        # two different entities never share a token.
        for width in range(4, len(digest) + 1):
            token = "<%s_%s>" % (label, digest[:width])
            bound = self._bound.get(token)
            if bound is None or bound == identity:
                self._bound[token] = identity
                self._pseudonyms[identity] = token
                return token
        raise RuntimeError("pseudonym space exhausted for %s" % label)


def _line_starts(text: str) -> List[int]:
    starts = [0]
    index = text.find("\n")
    while index != -1:
        starts.append(index + 1)
        index = text.find("\n", index + 1)
    return starts


def _position(starts: Sequence[int], offset: int) -> Tuple[int, int]:
    line_index = bisect_right(starts, offset) - 1
    return line_index + 1, offset - starts[line_index] + 1


_KEY_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_\-]*\Z")


def child_path(path: str, key: str) -> str:
    if _KEY_IDENTIFIER.match(key):
        return "%s.%s" % (path, key)
    escaped = key.replace("\\", "\\\\").replace("'", "\\'")
    return "%s['%s']" % (path, escaped)


class Scrubber:
    """Scrubs raw text, JSONL lines and whole JSON documents."""

    def __init__(
        self,
        rules: Sequence[Rule],
        mode: str = MODE_REDACT,
        style: str = STYLE_NUMBERED,
        salt: str = "",
    ):
        self.rules = list(rules)
        self.tokens = TokenFactory(mode=mode, style=style, salt=salt)

    # -- text -------------------------------------------------------------

    def scrub_text(self, text: str, source: str = "") -> Tuple[str, List[Finding]]:
        """Scrub a whole text blob, reporting line and column for every hit."""
        matches = find_matches(text, self.rules)
        if not matches:
            return text, []
        starts = _line_starts(text)
        pieces: List[str] = []
        findings: List[Finding] = []
        cursor = 0
        for match in matches:
            pieces.append(text[cursor:match.start])
            pieces.append(self.tokens.token(match.label, match.value))
            cursor = match.end
            line, column = _position(starts, match.start)
            findings.append(
                Finding(
                    label=match.label,
                    rule=match.rule,
                    source=source,
                    line=line,
                    column=column,
                    length=len(match.value),
                    digest=value_digest(match.value),
                )
            )
        pieces.append(text[cursor:])
        return "".join(pieces), findings

    def scrub_string(
        self,
        value: str,
        source: str = "",
        path: str = "$",
        line: Optional[int] = None,
    ) -> Tuple[str, List[Finding]]:
        """Scrub one JSON string value; findings carry the JSON path instead of a column."""
        matches = find_matches(value, self.rules)
        if not matches:
            return value, []
        starts = _line_starts(value)
        pieces: List[str] = []
        findings: List[Finding] = []
        cursor = 0
        for match in matches:
            pieces.append(value[cursor:match.start])
            pieces.append(self.tokens.token(match.label, match.value))
            cursor = match.end
            match_line, column = _position(starts, match.start)
            findings.append(
                Finding(
                    label=match.label,
                    rule=match.rule,
                    source=source,
                    line=(line + match_line - 1) if line is not None else match_line,
                    column=None,
                    path=path,
                    length=len(match.value),
                    digest=value_digest(match.value),
                )
            )
        pieces.append(value[cursor:])
        return "".join(pieces), findings

    # -- JSON -------------------------------------------------------------

    def scrub_document(
        self, document: Any, source: str = "", line: Optional[int] = None
    ) -> Tuple[Any, List[Finding]]:
        """Recursively scrub string values, leaving keys and JSON types intact."""
        findings: List[Finding] = []

        def walk(node: Any, path: str) -> Any:
            if isinstance(node, str):
                new_value, hits = self.scrub_string(node, source=source, path=path, line=line)
                findings.extend(hits)
                return new_value
            if isinstance(node, list):
                return [walk(item, "%s[%d]" % (path, index)) for index, item in enumerate(node)]
            if isinstance(node, dict):
                return {
                    key: walk(value, child_path(path, key) if isinstance(key, str) else path)
                    for key, value in node.items()
                }
            return node

        return walk(document, "$"), findings
