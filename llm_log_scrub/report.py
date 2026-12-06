"""Report building: per-type counts plus line/field locations."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Sequence

from .scrub import Finding

SCHEMA_VERSION = 1
_COLUMNS = ("source", "line", "column", "type", "rule", "sha256")
_HEADERS = ("FILE", "LINE", "COL", "TYPE", "RULE", "SHA256")


def _cell(value: Any) -> str:
    if value is None:
        return "-"
    return str(value)


@dataclass
class Report:
    mode: str = "redact"
    style: str = "numbered"
    findings: List[Finding] = field(default_factory=list)

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    def extend(self, findings: Sequence[Finding]) -> None:
        self.findings.extend(findings)

    def counts(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for finding in self.findings:
            counts[finding.label] = counts.get(finding.label, 0) + 1
        return dict(sorted(counts.items(), key=lambda item: (-item[1], item[0])))

    @property
    def clean(self) -> bool:
        return not self.findings

    @property
    def total(self) -> int:
        return len(self.findings)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool": "llm-log-scrub",
            "schema": SCHEMA_VERSION,
            "mode": self.mode,
            "style": self.style,
            "clean": self.clean,
            "total": self.total,
            "counts": self.counts(),
            "findings": [finding.as_dict() for finding in self.findings],
        }

    def render_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False) + "\n"

    def render_table(self) -> str:
        rows = [
            [
                _cell(finding.source),
                _cell(finding.line),
                _cell(finding.column),
                _cell(finding.path or finding.label),
                finding.rule,
                finding.digest,
            ]
            for finding in self.findings
        ]
        widths = [len(header) for header in _HEADERS]
        for row in rows:
            for index, value in enumerate(row):
                widths[index] = max(widths[index], len(value))
        lines = []
        header = "  ".join(
            _HEADERS[index].ljust(widths[index]) for index in range(len(_HEADERS))
        )
        lines.append(header.rstrip())
        for row in rows:
            cells = []
            for index, value in enumerate(row):
                cell = value.rjust(widths[index]) if index in (1, 2) else value.ljust(widths[index])
                cells.append(cell)
            lines.append("  ".join(cells).rstrip())
        return "\n".join(lines) + "\n"

    def summary(self) -> str:
        if self.clean:
            return "clean: no sensitive data found"
        counts = self.counts()
        parts = ", ".join("%s %d" % (label, count) for label, count in counts.items())
        word = "finding" if self.total == 1 else "findings"
        return "%d %s (%s)" % (self.total, word, parts)
