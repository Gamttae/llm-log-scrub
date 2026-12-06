"""Command line entry point for llm-log-scrub."""

from __future__ import annotations

import argparse
import gzip
import json
import os
import sys
from pathlib import Path
from typing import Iterator, List, Optional, Sequence, Tuple

from . import __version__
from .detectors import BUILTIN_RULES, check_rule_names, select_rules
from .report import Report
from .scrub import MODE_PSEUDONYMIZE, MODE_REDACT, STYLE_NUMBERED, STYLE_TYPED, Scrubber

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_FINDINGS = 2

KNOWN_SUFFIXES = (".jsonl", ".ndjson", ".json", ".log", ".txt", ".out", ".gz")
SKIP_DIRS = {".git", ".hg", ".svn", "__pycache__", "node_modules", ".venv", "venv"}


class CliError(Exception):
    """A problem with the input or arguments; reported as ``error: ...``."""


class _Parser(argparse.ArgumentParser):
    """argparse exits 2 on usage errors; keep 2 for "findings" instead."""

    def error(self, message: str) -> None:  # type: ignore[override]
        self.print_usage(sys.stderr)
        sys.stderr.write("error: %s\n" % message)
        raise SystemExit(EXIT_ERROR)


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="llm-log-scrub",
        description=(
            "Find and mask API keys, tokens and personal data in LLM prompts, "
            "traces and logs. Standard library only."
        ),
        epilog=(
            "exit codes: 0 clean, 1 usage or input error, 2 findings in --check mode. "
            "Scrubbed content goes to stdout; the report goes to stderr."
        ),
    )
    parser.add_argument(
        "paths",
        nargs="*",
        metavar="PATH",
        help="files or directories to scrub; use - for stdin (default)",
    )
    parser.add_argument("-o", "--output", help="write scrubbed content here (file, or directory)")
    parser.add_argument(
        "--as",
        dest="as_kind",
        choices=("auto", "text", "jsonl", "json"),
        default="auto",
        help="treat input as this format instead of guessing from the file name",
    )
    parser.add_argument(
        "--raw",
        action="store_true",
        help="scrub every input as plain text, never parsing JSON or JSONL",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="write no content; exit 2 when anything sensitive is found",
    )
    parser.add_argument(
        "--report", action="store_true", help="print the findings report to stderr"
    )
    parser.add_argument(
        "--format",
        dest="report_format",
        choices=("table", "json"),
        default="table",
        help="report format (default: table)",
    )
    parser.add_argument("--report-file", help="also write the report to this file")
    parser.add_argument(
        "--pseudonymize",
        action="store_true",
        help="replace hits with stable tokens such as <EMAIL_a3f1> instead of [EMAIL_1]",
    )
    parser.add_argument(
        "--salt",
        default="",
        help="salt for --pseudonymize (default: empty, so tokens match across runs)",
    )
    parser.add_argument(
        "--style",
        choices=(STYLE_NUMBERED, STYLE_TYPED),
        default=STYLE_NUMBERED,
        help="redaction token style (default: [EMAIL_1], typed: [REDACTED:EMAIL])",
    )
    parser.add_argument(
        "--pattern",
        action="append",
        default=[],
        metavar="NAME=REGEX",
        help="extra detector; may be repeated",
    )
    parser.add_argument(
        "--disable",
        action="append",
        default=[],
        metavar="RULES",
        help="comma separated rule names or labels to skip",
    )
    parser.add_argument(
        "--only",
        action="append",
        default=[],
        metavar="RULES",
        help="comma separated rule names or labels to run, nothing else",
    )
    parser.add_argument(
        "--list-rules", action="store_true", help="list the built-in detectors and exit"
    )
    parser.add_argument("--quiet", action="store_true", help="no report, no summary")
    parser.add_argument("--version", action="version", version="llm-log-scrub " + __version__)
    return parser


# ---------------------------------------------------------------------------
# input and output helpers
# ---------------------------------------------------------------------------


def _split_list(values: Sequence[str]) -> List[str]:
    items: List[str] = []
    for value in values:
        for part in value.split(","):
            part = part.strip()
            if part:
                items.append(part)
    return items


def _iter_directory(root: str) -> Iterator[str]:
    for current, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(name for name in dirnames if name not in SKIP_DIRS)
        for filename in sorted(filenames):
            if filename.lower().endswith(KNOWN_SUFFIXES):
                yield os.path.join(current, filename)


def expand_paths(paths: Sequence[str]) -> List[str]:
    expanded: List[str] = []
    for path in paths:
        if path == "-":
            expanded.append(path)
        elif os.path.isdir(path):
            found = list(_iter_directory(path))
            if not found:
                raise CliError("no .jsonl/.json/.log/.txt files under %s" % path)
            expanded.extend(found)
        elif os.path.exists(path):
            expanded.append(path)
        else:
            raise CliError("no such file or directory: %s" % path)
    return expanded


def read_source(path: str) -> Tuple[str, bytes]:
    if path == "-":
        return "<stdin>", sys.stdin.buffer.read()
    try:
        data = Path(path).read_bytes()
    except OSError as exc:
        raise CliError("cannot read %s: %s" % (path, exc.strerror or exc)) from None
    if path.lower().endswith(".gz"):
        try:
            data = gzip.decompress(data)
        except OSError as exc:
            raise CliError("cannot decompress %s: %s" % (path, exc)) from None
    return path, data


def resolve_kind(name: str, as_kind: str, raw: bool) -> str:
    if raw:
        return "text"
    if as_kind != "auto":
        return as_kind
    lowered = name.lower()
    if lowered.endswith(".gz"):
        lowered = lowered[:-3]
    if lowered.endswith((".jsonl", ".ndjson")):
        return "jsonl"
    if lowered.endswith(".json"):
        return "json"
    return "text"


def _iter_lines(text: str) -> Iterator[Tuple[str, str]]:
    """Yield (line without ending, original ending) so CRLF survives the round trip."""
    start = 0
    length = len(text)
    while start < length:
        index = text.find("\n", start)
        if index == -1:
            yield text[start:], ""
            return
        line = text[start:index]
        if line.endswith("\r"):
            yield line[:-1], "\r\n"
        else:
            yield line, "\n"
        start = index + 1


def _write_stdout(payload: bytes) -> None:
    stream = getattr(sys.stdout, "buffer", None)
    if stream is None:  # a test double without a binary buffer
        sys.stdout.write(payload.decode("utf-8", "surrogateescape"))
        return
    stream.write(payload)
    stream.flush()


# ---------------------------------------------------------------------------
# scrubbing per format
# ---------------------------------------------------------------------------


def scrub_plain(text: str, name: str, scrubber: Scrubber, report: Report) -> str:
    new_text, findings = scrubber.scrub_text(text, source=name)
    report.extend(findings)
    return new_text


def scrub_jsonl(text: str, name: str, scrubber: Scrubber, report: Report) -> str:
    pieces: List[str] = []
    for number, (core, ending) in enumerate(_iter_lines(text), 1):
        if not core.strip():
            pieces.append(core + ending)
            continue
        try:
            document = json.loads(core)
        except json.JSONDecodeError:
            new_line, findings = scrubber.scrub_text(core, source=name)
            for finding in findings:
                finding.line = (finding.line or 1) + number - 1
            report.extend(findings)
            pieces.append(new_line + ending)
            continue
        new_document, findings = scrubber.scrub_document(document, source=name, line=number)
        report.extend(findings)
        pieces.append(json.dumps(new_document, ensure_ascii=False) + ending)
    return "".join(pieces)


def scrub_json_document(text: str, name: str, scrubber: Scrubber, report: Report) -> str:
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise CliError(
            "%s: invalid JSON (%s); scrub it as plain text with --as text" % (name, exc.msg)
        ) from None
    new_document, findings = scrubber.scrub_document(document, source=name)
    report.extend(findings)
    indent = 2 if "\n" in text.strip() else None
    rendered = json.dumps(new_document, ensure_ascii=False, indent=indent)
    if text.endswith("\n"):
        rendered += "\n"
    return rendered


SCRUBBERS = {
    "text": scrub_plain,
    "jsonl": scrub_jsonl,
    "json": scrub_json_document,
}


# ---------------------------------------------------------------------------
# report output
# ---------------------------------------------------------------------------


def render_report(report: Report, report_format: str) -> str:
    if report_format == "json":
        return report.render_json()
    if report.clean:
        return report.summary() + "\n"
    return report.render_table() + "\n%s\n" % report.summary()


def emit_report(report: Report, args: argparse.Namespace) -> None:
    if args.quiet:
        return
    if not (args.report or args.check or args.report_file):
        return
    rendered = render_report(report, args.report_format)
    if args.report or args.check or not args.report_file:
        sys.stderr.write(rendered)
    if args.report_file:
        try:
            Path(args.report_file).write_text(rendered, encoding="utf-8")
        except OSError as exc:
            raise CliError("cannot write report: %s" % (exc.strerror or exc)) from None


def write_outputs(
    args: argparse.Namespace, results: Sequence[Tuple[str, bytes]]
) -> None:
    output = args.output
    if output:
        multiple = len(results) > 1
        if multiple and os.path.exists(output) and not os.path.isdir(output):
            raise CliError("--output must be a directory when scrubbing several files")
        if multiple:
            os.makedirs(output, exist_ok=True)
        for name, payload in results:
            if os.path.isdir(output) or multiple:
                base = "stdin" if name == "<stdin>" else os.path.basename(name)
                if base.lower().endswith(".gz"):
                    base = base[:-3]
                target = os.path.join(output, base)
            else:
                target = output
            try:
                Path(target).write_bytes(payload)
            except OSError as exc:
                raise CliError("cannot write %s: %s" % (target, exc.strerror or exc)) from None
        return
    for _name, payload in results:
        _write_stdout(payload)


# ---------------------------------------------------------------------------
# entry point
# ---------------------------------------------------------------------------


def list_rules() -> str:
    lines = ["%-16s %-16s %s" % ("NAME", "LABEL", "WHAT IT MATCHES")]
    for rule in BUILTIN_RULES:
        lines.append("%-16s %-16s %s" % (rule.name, rule.label, rule.description))
    return "\n".join(lines) + "\n"


def run(args: argparse.Namespace) -> int:
    if args.list_rules:
        sys.stdout.write(list_rules())
        return EXIT_OK
    if args.salt and not args.pseudonymize:
        raise CliError("--salt only applies together with --pseudonymize")

    disabled = _split_list(args.disable)
    only = _split_list(args.only)
    for label, names in (("--disable", disabled), ("--only", only)):
        unknown = check_rule_names(names)
        if unknown:
            raise CliError(
                "%s: unknown rule(s): %s (see --list-rules)" % (label, ", ".join(unknown))
            )
    try:
        rules = select_rules(disabled=disabled, only=only, custom=args.pattern)
    except ValueError as exc:
        raise CliError(str(exc)) from None

    mode = MODE_PSEUDONYMIZE if args.pseudonymize else MODE_REDACT
    scrubber = Scrubber(rules, mode=mode, style=args.style, salt=args.salt)
    report = Report(mode=mode, style=args.style if mode == MODE_REDACT else "hash")

    paths = expand_paths(args.paths or ["-"])
    results: List[Tuple[str, bytes]] = []
    for path in paths:
        name, raw = read_source(path)
        kind = resolve_kind(name, args.as_kind, args.raw)
        text = raw.decode("utf-8", "surrogateescape")
        try:
            scrubbed = SCRUBBERS[kind](text, name, scrubber, report)
        except CliError:
            raise
        except (ValueError, RecursionError) as exc:
            raise CliError("%s: %s" % (name, exc)) from None
        results.append((name, scrubbed.encode("utf-8", "surrogateescape")))

    if not args.check:
        write_outputs(args, results)
    emit_report(report, args)

    if args.check and not report.clean:
        return EXIT_FINDINGS
    return EXIT_OK


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return run(args)
    except CliError as exc:
        sys.stderr.write("error: %s\n" % exc)
        return EXIT_ERROR
    except BrokenPipeError:
        try:
            sys.stdout.close()
        except Exception:  # pragma: no cover - best effort on a closed pipe
            pass
        return EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
