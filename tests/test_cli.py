"""End-to-end CLI behaviour: formats, exit codes, reports and output files."""

import gzip
import io
import json
import subprocess
import sys

import pytest

from llm_log_scrub import __version__
from llm_log_scrub.cli import main


def run(*args):
    return main([str(arg) for arg in args])


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as excinfo:
        run("--version")
    assert excinfo.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_help_flag(capsys):
    with pytest.raises(SystemExit) as excinfo:
        run("--help")
    assert excinfo.value.code == 0
    assert "llm-log-scrub" in capsys.readouterr().out


def test_unknown_option_exits_one(capsys):
    with pytest.raises(SystemExit) as excinfo:
        run("--nope")
    assert excinfo.value.code == 1
    assert "error:" in capsys.readouterr().err


def test_stdin_is_the_default_input(monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"mail a@example.com\n")))
    assert run() == 0
    assert capsys.readouterr().out == "mail [EMAIL_1]\n"


def test_text_file_is_scrubbed_to_stdout(tmp_path, capsys):
    path = tmp_path / "app.log"
    path.write_text("user a@example.com from 10.1.2.3\n", encoding="utf-8")
    assert run(path) == 0
    captured = capsys.readouterr()
    assert captured.out == "user [EMAIL_1] from [IPV4_1]\n"
    assert captured.err == ""


def test_output_file(tmp_path, capsys):
    source = tmp_path / "app.log"
    source.write_text("a@example.com\n", encoding="utf-8")
    target = tmp_path / "clean.log"
    assert run(source, "-o", target) == 0
    assert target.read_text(encoding="utf-8") == "[EMAIL_1]\n"
    assert capsys.readouterr().out == ""


def test_check_clean_input_exits_zero(tmp_path, capsys):
    path = tmp_path / "clean.log"
    path.write_text("nothing sensitive\n", encoding="utf-8")
    assert run("--check", path) == 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "clean" in captured.err


def test_check_dirty_input_exits_two(tmp_path, capsys):
    path = tmp_path / "dirty.log"
    path.write_text("a@example.com\n", encoding="utf-8")
    assert run("--check", path) == 2
    assert capsys.readouterr().out == ""


def test_redact_without_check_still_exits_zero(tmp_path, capsys):
    path = tmp_path / "dirty.log"
    path.write_text("a@example.com\n", encoding="utf-8")
    assert run(path) == 0
    capsys.readouterr()


def test_report_table_goes_to_stderr(tmp_path, capsys):
    path = tmp_path / "dirty.log"
    path.write_text("line one\na@example.com\n", encoding="utf-8")
    assert run("--report", path) == 0
    err = capsys.readouterr().err
    assert "FILE" in err
    assert "EMAIL" in err
    assert "2" in err  # line number
    assert "1 finding" in err


def test_report_json(tmp_path, capsys):
    path = tmp_path / "dirty.log"
    path.write_text("a@example.com 10.1.2.3\n", encoding="utf-8")
    assert run("--report", "--format", "json", path) == 0
    report = json.loads(capsys.readouterr().err)
    assert report["tool"] == "llm-log-scrub"
    assert report["clean"] is False
    assert report["total"] == 2
    assert report["counts"] == {"EMAIL": 1, "IPV4": 1}
    assert report["findings"][0]["type"] == "EMAIL"
    assert report["findings"][0]["line"] == 1
    assert report["findings"][0]["column"] == 1


def test_report_json_never_contains_the_secret(tmp_path, capsys):
    path = tmp_path / "dirty.log"
    path.write_text("a@example.com\n", encoding="utf-8")
    assert run("--check", "--format", "json", path) == 2
    err = capsys.readouterr().err
    assert "a@example.com" not in err


def test_report_file_only(tmp_path, capsys):
    path = tmp_path / "dirty.log"
    path.write_text("a@example.com\n", encoding="utf-8")
    report_path = tmp_path / "report.json"
    assert run("--format", "json", "--report-file", report_path, path) == 0
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["total"] == 1
    assert capsys.readouterr().err == ""


def test_quiet_suppresses_the_report(tmp_path, capsys):
    path = tmp_path / "dirty.log"
    path.write_text("a@example.com\n", encoding="utf-8")
    assert run("--check", "--quiet", path) == 2
    assert capsys.readouterr().err == ""


def test_pseudonymize_output(tmp_path, capsys):
    path = tmp_path / "dirty.log"
    path.write_text("a@example.com and a@example.com\n", encoding="utf-8")
    assert run("--pseudonymize", path) == 0
    out = capsys.readouterr().out.strip()
    left, _, right = out.partition(" and ")
    assert left.startswith("<EMAIL_") and left == right


def test_salt_requires_pseudonymize(tmp_path, capsys):
    path = tmp_path / "dirty.log"
    path.write_text("a@example.com\n", encoding="utf-8")
    assert run("--salt", "pepper", path) == 1
    assert "--pseudonymize" in capsys.readouterr().err


def test_typed_style(tmp_path, capsys):
    path = tmp_path / "dirty.log"
    path.write_text("a@example.com b@example.com\n", encoding="utf-8")
    assert run("--style", "typed", path) == 0
    assert capsys.readouterr().out == "[REDACTED:EMAIL] [REDACTED:EMAIL]\n"


def test_custom_pattern(tmp_path, capsys):
    path = tmp_path / "dirty.log"
    path.write_text("badge EMP-12345 ok\n", encoding="utf-8")
    assert run("--pattern", r"EMPLOYEE_ID=EMP-\d{5}", path) == 0
    assert capsys.readouterr().out == "badge [EMPLOYEE_ID_1] ok\n"


def test_custom_pattern_error_is_reported(tmp_path, capsys):
    path = tmp_path / "dirty.log"
    path.write_text("x\n", encoding="utf-8")
    assert run("--pattern", "EMP-\\d{5}", path) == 1
    assert "NAME=REGEX" in capsys.readouterr().err


def test_disable_rule(tmp_path, capsys):
    path = tmp_path / "dirty.log"
    path.write_text("a@example.com " + "sk-abcdefg" + "hijklmnopq" + "rstuvwxyz01" + "\n", encoding="utf-8")
    assert run("--disable", "email", path) == 0
    assert capsys.readouterr().out.startswith("a@example.com [OPENAI_KEY_1]")


def test_unknown_disable_name_is_reported(tmp_path, capsys):
    path = tmp_path / "dirty.log"
    path.write_text("x\n", encoding="utf-8")
    assert run("--disable", "ghost", path) == 1
    assert "--list-rules" in capsys.readouterr().err


def test_only_rule(tmp_path, capsys):
    path = tmp_path / "dirty.log"
    path.write_text("a@example.com " + "sk-abcdefg" + "hijklmnopq" + "rstuvwxyz01" + "\n", encoding="utf-8")
    assert run("--only", "email", path) == 0
    out = capsys.readouterr().out
    assert out.startswith("[EMAIL_1] sk-abc")


def test_list_rules(capsys):
    assert run("--list-rules") == 0
    out = capsys.readouterr().out
    for name in ("email", "ipv4", "jwt", "openai_key", "phone"):
        assert name in out


def test_jsonl_lines_stay_json(tmp_path, capsys):
    path = tmp_path / "trace.jsonl"
    path.write_text(
        json.dumps({"content": "mail a@example.com", "n": 2}) + "\n"
        + json.dumps({"nested": {"ip": "10.1.2.3"}}) + "\n",
        encoding="utf-8",
    )
    assert run(path) == 0
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 2
    assert json.loads(lines[0]) == {"content": "mail [EMAIL_1]", "n": 2}
    assert json.loads(lines[1]) == {"nested": {"ip": "[IPV4_1]"}}


def test_jsonl_broken_line_falls_back_to_text(tmp_path, capsys):
    path = tmp_path / "trace.jsonl"
    path.write_text('{"ok": true}\nnot json a@example.com\n', encoding="utf-8")
    assert run(path) == 0
    lines = capsys.readouterr().out.splitlines()
    assert json.loads(lines[0]) == {"ok": True}
    assert lines[1] == "not json [EMAIL_1]"


def test_jsonl_gzip_input(tmp_path, capsys):
    path = tmp_path / "trace.jsonl.gz"
    payload = json.dumps({"content": "a@example.com"}).encode("utf-8") + b"\n"
    path.write_bytes(gzip.compress(payload))
    assert run(path) == 0
    assert json.loads(capsys.readouterr().out) == {"content": "[EMAIL_1]"}


def test_json_document_is_pretty_printed(tmp_path, capsys):
    path = tmp_path / "trace.json"
    path.write_text(
        json.dumps({"messages": [{"content": "a@example.com"}]}, indent=2) + "\n",
        encoding="utf-8",
    )
    assert run(path) == 0
    out = capsys.readouterr().out
    assert out.endswith("\n")
    assert json.loads(out) == {"messages": [{"content": "[EMAIL_1]"}]}
    assert "\n  " in out


def test_invalid_json_document_is_an_error(tmp_path, capsys):
    path = tmp_path / "trace.json"
    path.write_text("{not json", encoding="utf-8")
    assert run(path) == 1
    assert "--as text" in capsys.readouterr().err


def test_as_text_keeps_the_file_verbatim(tmp_path, capsys):
    path = tmp_path / "trace.json"
    path.write_text('{"content": "a@example.com"}\n', encoding="utf-8")
    assert run("--as", "text", path) == 0
    assert capsys.readouterr().out == '{"content": "[EMAIL_1]"}\n'


def test_raw_flag_on_jsonl(tmp_path, capsys):
    path = tmp_path / "trace.jsonl"
    path.write_text('{"a": 1, "b": "a@example.com"}\n', encoding="utf-8")
    assert run("--raw", path) == 0
    assert capsys.readouterr().out == '{"a": 1, "b": "[EMAIL_1]"}\n'


def test_directory_input(tmp_path, capsys):
    (tmp_path / "one.log").write_text("a@example.com\n", encoding="utf-8")
    (tmp_path / "two.jsonl").write_text(json.dumps({"ip": "10.1.2.3"}) + "\n", encoding="utf-8")
    (tmp_path / "skip.bin").write_bytes(b"a@example.com")
    assert run("--check", "--format", "json", tmp_path) == 2
    report = json.loads(capsys.readouterr().err)
    assert report["total"] == 2


def test_missing_path_is_an_error(tmp_path, capsys):
    assert run(tmp_path / "nope.log") == 1
    assert "no such file" in capsys.readouterr().err


def test_multiple_inputs_need_a_directory_output(tmp_path, capsys):
    first = tmp_path / "one.log"
    second = tmp_path / "two.log"
    first.write_text("a@example.com\n", encoding="utf-8")
    second.write_text("b@example.com\n", encoding="utf-8")
    target = tmp_path / "out.txt"
    target.write_text("busy\n", encoding="utf-8")
    assert run(first, second, "-o", target) == 1
    assert "directory" in capsys.readouterr().err


def test_multiple_inputs_into_a_directory(tmp_path, capsys):
    first = tmp_path / "one.log"
    second = tmp_path / "two.log"
    first.write_text("a@example.com\n", encoding="utf-8")
    second.write_text("b@example.com\n", encoding="utf-8")
    out_dir = tmp_path / "out"
    assert run(first, second, "-o", out_dir) == 0
    assert (out_dir / "one.log").read_text(encoding="utf-8") == "[EMAIL_1]\n"
    # numbering continues across the inputs of one run
    assert (out_dir / "two.log").read_text(encoding="utf-8") == "[EMAIL_2]\n"
    capsys.readouterr()


def test_module_entry_point(tmp_path):
    source = tmp_path / "app.log"
    source.write_text("a@example.com\n", encoding="utf-8")
    result = subprocess.run(
        [sys.executable, "-m", "llm_log_scrub", str(source)],
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0
    assert result.stdout.decode("utf-8") == "[EMAIL_1]\n"


# --------------------------------------------------------------------------- narrowing


def test_phone_fires_on_an_order_shaped_number_by_default(tmp_path, capsys):
    path = tmp_path / "orders.log"
    path.write_text("order 1234-5678-9012 shipped\n", encoding="utf-8")
    assert run(path) == 0
    assert capsys.readouterr().out == "order [PHONE_1] shipped\n"


def test_disable_phone_keeps_order_numbers_readable(tmp_path, capsys):
    path = tmp_path / "orders.log"
    path.write_text("order 1234-5678-9012 for a@example.com\n", encoding="utf-8")
    assert run("--disable", "phone", path) == 0
    assert capsys.readouterr().out == "order 1234-5678-9012 for [EMAIL_1]\n"


def test_disable_phone_leaves_separated_numbers_alone(tmp_path, capsys):
    path = tmp_path / "orders.log"
    path.write_text("order 1234-5678-9012\n", encoding="utf-8")
    assert run("--disable", "phone", path) == 0
    assert capsys.readouterr().out == "order 1234-5678-9012\n"


def test_only_api_key_email_jwt_alias_limits_every_other_rule(tmp_path, capsys):
    path = tmp_path / "trace.log"
    path.write_text(
        "x-api-key: abcd1234efgh5678 to a@example.com at 10.1.2.3 phone 010-1234-5678\n",
        encoding="utf-8",
    )
    assert run("--only", "api_key,email,jwt", path) == 0
    assert (
        capsys.readouterr().out
        == "[API_KEY_1] to [EMAIL_1] at 10.1.2.3 phone 010-1234-5678\n"
    )


def test_only_keeps_custom_patterns(tmp_path, capsys):
    path = tmp_path / "trace.log"
    path.write_text("badge EMP-12345 a\u0040example.com\n", encoding="utf-8")
    assert run("--only", "email", "--pattern", r"EMPLOYEE_ID=EMP-\d{5}", path) == 0
    assert capsys.readouterr().out == "badge [EMPLOYEE_ID_1] [EMAIL_1]\n"


def test_check_with_only_ignores_rules_that_are_off(tmp_path, capsys):
    path = tmp_path / "orders.log"
    path.write_text("order 1234-5678-9012\n", encoding="utf-8")
    assert run("--check", "--only", "email,jwt", path) == 0
    assert capsys.readouterr().out == ""


def test_check_with_only_still_fails_on_a_selected_rule(tmp_path, capsys):
    path = tmp_path / "orders.log"
    path.write_text("order 1234-5678-9012 for a@example.com\n", encoding="utf-8")
    assert run("--check", "--only", "email,jwt", path) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "EMAIL" in captured.err
    assert "PHONE" not in captured.err


def test_disable_comma_separated_list(tmp_path, capsys):
    path = tmp_path / "orders.log"
    path.write_text("order 1234-5678-9012 a@example.com\n", encoding="utf-8")
    assert run("--disable", "phone,email", path) == 0
    assert capsys.readouterr().out == "order 1234-5678-9012 a@example.com\n"


def test_only_with_every_rule_disabled_is_an_error(tmp_path, capsys):
    path = tmp_path / "trace.log"
    path.write_text("x\n", encoding="utf-8")
    assert run("--only", "ghost", path) == 1
    assert "unknown rule" in capsys.readouterr().err
