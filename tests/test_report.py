"""Report rendering and counts."""

import json

from llm_log_scrub.report import Report
from llm_log_scrub.scrub import Finding


def sample_report():
    return Report(
        mode="redact",
        style="numbered",
        findings=[
            Finding(
                label="EMAIL",
                rule="email",
                source="app.jsonl",
                line=2,
                column=14,
                length=13,
                digest="deadbeef",
            ),
            Finding(
                label="OPENAI_KEY",
                rule="openai_key",
                source="app.jsonl",
                line=5,
                column=None,
                path="$.messages[0].content",
                length=32,
                digest="cafebabe",
            ),
        ],
    )


def test_counts_are_sorted_by_size():
    report = sample_report()
    assert report.counts() == {"EMAIL": 1, "OPENAI_KEY": 1}
    assert report.total == 2
    assert report.clean is False


def test_clean_report():
    report = Report()
    assert report.clean is True
    assert report.total == 0
    assert report.counts() == {}
    assert report.summary() == "clean: no sensitive data found"


def test_summary_lists_types():
    assert sample_report().summary() == "2 findings (EMAIL 1, OPENAI_KEY 1)"


def test_table_has_one_row_per_finding():
    text = sample_report().render_table()
    lines = text.strip().splitlines()
    assert lines[0].split() == ["FILE", "LINE", "COL", "TYPE", "RULE", "SHA256"]
    assert len(lines) == 3
    assert "app.jsonl" in lines[1]
    assert "$.messages[0].content" in lines[2]
    assert "deadbeef" in lines[1]


def test_json_report_shape():
    report = sample_report()
    payload = json.loads(report.render_json())
    assert payload["schema"] == 1
    assert payload["mode"] == "redact"
    assert payload["style"] == "numbered"
    assert payload["clean"] is False
    assert payload["counts"] == {"EMAIL": 1, "OPENAI_KEY": 1}
    assert payload["findings"][1]["path"] == "$.messages[0].content"
    assert payload["findings"][1]["column"] is None


def test_finding_as_dict_has_no_raw_value():
    finding = sample_report().findings[0]
    payload = finding.as_dict()
    assert set(payload) == {
        "source",
        "line",
        "column",
        "path",
        "type",
        "rule",
        "length",
        "sha256_8",
    }
    assert "a@example.com" not in json.dumps(payload)
