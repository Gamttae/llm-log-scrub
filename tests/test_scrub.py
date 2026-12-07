"""Replacement behaviour: numbering, pseudonyms, JSON structure and positions."""

import json

import pytest

from llm_log_scrub.detectors import BUILTIN_RULES, select_rules
from llm_log_scrub.scrub import Scrubber, TokenFactory, child_path, value_digest


@pytest.fixture()
def scrubber():
    return Scrubber(BUILTIN_RULES)


def test_redact_numbered_token(scrubber):
    out, findings = scrubber.scrub_text("mail a@example.com now")
    assert out == "mail [EMAIL_1] now"
    assert [finding.label for finding in findings] == ["EMAIL"]
    assert findings[0].length == len("a@example.com")
    assert findings[0].line == 1
    assert findings[0].column == 6


def test_same_value_keeps_the_same_number(scrubber):
    out, findings = scrubber.scrub_text("a@example.com and a@example.com")
    assert out == "[EMAIL_1] and [EMAIL_1]"
    assert len(findings) == 2


def test_different_values_get_new_numbers(scrubber):
    out, _ = scrubber.scrub_text("a@example.com then b@example.com")
    assert out == "[EMAIL_1] then [EMAIL_2]"


def test_counters_are_independent_per_label(scrubber):
    out, _ = scrubber.scrub_text("a@example.com 10.1.2.3 b@example.com")
    assert out == "[EMAIL_1] [IPV4_1] [EMAIL_2]"


def test_typed_style_repeats_one_label():
    scrubber = Scrubber(BUILTIN_RULES, style="typed")
    out, _ = scrubber.scrub_text("a@example.com b@example.com")
    assert out == "[REDACTED:EMAIL] [REDACTED:EMAIL]"


def test_pseudonym_token_format():
    scrubber = Scrubber(BUILTIN_RULES, mode="pseudonymize")
    out, _ = scrubber.scrub_text("a@example.com")
    assert out.startswith("<EMAIL_")
    assert out.endswith(">")
    body = out[len("<EMAIL_") : -1]
    assert len(body) == 4
    int(body, 16)


def test_pseudonyms_are_stable_for_one_value():
    scrubber = Scrubber(BUILTIN_RULES, mode="pseudonymize")
    first, _ = scrubber.scrub_text("a@example.com")
    second, _ = scrubber.scrub_text("again a@example.com")
    assert second == "again " + first


def test_pseudonyms_differ_for_different_values():
    scrubber = Scrubber(BUILTIN_RULES, mode="pseudonymize")
    out, _ = scrubber.scrub_text("a@example.com b@example.com")
    left, right = out.split()
    assert left != right


def test_pseudonyms_are_stable_across_runs_without_salt():
    first, _ = Scrubber(BUILTIN_RULES, mode="pseudonymize").scrub_text("a@example.com")
    second, _ = Scrubber(BUILTIN_RULES, mode="pseudonymize").scrub_text("a@example.com")
    assert first == second


def test_salt_changes_the_pseudonym():
    plain, _ = Scrubber(BUILTIN_RULES, mode="pseudonymize").scrub_text("a@example.com")
    salted, _ = Scrubber(BUILTIN_RULES, mode="pseudonymize", salt="pepper").scrub_text(
        "a@example.com"
    )
    assert plain != salted


def test_email_case_variants_share_a_pseudonym():
    scrubber = Scrubber(BUILTIN_RULES, mode="pseudonymize")
    out, _ = scrubber.scrub_text("A@Example.com a@example.com")
    assert len(set(out.split())) == 1


def test_phone_formatting_variants_share_a_pseudonym():
    scrubber = Scrubber(BUILTIN_RULES, mode="pseudonymize")
    out, _ = scrubber.scrub_text("010-1234-5678 and 010.1234.5678")
    tokens = [part for part in out.split() if part.startswith("<")]
    assert len(tokens) == 2
    assert len(set(tokens)) == 1


def test_token_factory_rejects_bad_mode():
    with pytest.raises(ValueError):
        TokenFactory(mode="erase")
    with pytest.raises(ValueError):
        TokenFactory(style="stars")


def test_positions_on_later_lines():
    scrubber = Scrubber(BUILTIN_RULES)
    text = "line one\nline two a@example.com\n"
    _, findings = scrubber.scrub_text(text)
    assert findings[0].line == 2
    assert findings[0].column == 10


def test_crlf_line_endings_survive():
    scrubber = Scrubber(BUILTIN_RULES)
    text = "a@example.com\r\nplain\r\n"
    out, findings = scrubber.scrub_text(text)
    assert out == "[EMAIL_1]\r\nplain\r\n"
    assert findings[0].line == 1


def test_unicode_text_is_preserved():
    scrubber = Scrubber(BUILTIN_RULES)
    text = "메일 a@example.com 로 보내줘"
    out, _ = scrubber.scrub_text(text)
    assert out == "메일 [EMAIL_1] 로 보내줘"


def test_clean_text_is_returned_unchanged():
    scrubber = Scrubber(BUILTIN_RULES)
    text = "nothing to see here\n"
    out, findings = scrubber.scrub_text(text)
    assert out == text
    assert findings == []


def test_json_nested_structure_is_preserved():
    scrubber = Scrubber(BUILTIN_RULES)
    document = {
        "id": 1,
        "messages": [
            {"role": "user", "content": "mail a@example.com"},
            {"role": "assistant", "content": "ok", "meta": {"ip": "10.1.2.3"}},
        ],
    }
    new_document, findings = scrubber.scrub_document(document)
    assert new_document["messages"][0]["content"] == "mail [EMAIL_1]"
    assert new_document["messages"][1]["meta"]["ip"] == "[IPV4_1]"
    assert new_document["id"] == 1
    assert new_document["messages"][1]["role"] == "assistant"
    assert {finding.path for finding in findings} == {
        "$.messages[0].content",
        "$.messages[1].meta.ip",
    }


def test_json_keys_are_never_rewritten():
    scrubber = Scrubber(BUILTIN_RULES)
    document = {"a@example.com": "value"}
    new_document, findings = scrubber.scrub_document(document)
    assert list(new_document) == ["a@example.com"]
    assert findings == []


def test_json_non_string_scalars_are_untouched():
    scrubber = Scrubber(BUILTIN_RULES)
    document = {"a": True, "b": None, "c": 1.25, "d": ["x", 0]}
    new_document, findings = scrubber.scrub_document(document)
    assert new_document == document
    assert findings == []


def test_json_line_numbers_shift_with_the_source_line():
    scrubber = Scrubber(BUILTIN_RULES)
    document = {"content": "mail a@example.com\nthen b@example.com"}
    _, findings = scrubber.scrub_document(document, line=7)
    assert [finding.line for finding in findings] == [7, 8]
    assert all(finding.column is None for finding in findings)


def test_json_round_trip_stays_valid():
    scrubber = Scrubber(BUILTIN_RULES)
    document = {"a": ["sk-abcdefg" + "hijklmnopq" + "rstuvwxyz01", {"b": "10.1.2.3"}]}
    new_document, _ = scrubber.scrub_document(document)
    assert json.loads(json.dumps(new_document)) == new_document


def test_child_path_quotes_odd_keys():
    assert child_path("$", "messages") == "$.messages"
    assert child_path("$", "a.b") == "$['a.b']"
    assert child_path("$", "it's") == "$['it\\'s']"


def test_value_digest_is_stable_and_short():
    assert value_digest("a@example.com") == value_digest("a@example.com")
    assert len(value_digest("a@example.com")) == 8
    assert value_digest("a@example.com") != value_digest("b@example.com")


def test_pseudonymize_keeps_context_between_turns():
    scrubber = Scrubber(BUILTIN_RULES, mode="pseudonymize")
    first, _ = scrubber.scrub_text("user: a@example.com wants a refund")
    second, _ = scrubber.scrub_text("agent: checking order for a@example.com")
    token = first.split()[1]
    assert token in second


def test_only_selected_rules_are_replaced():
    scrubber = Scrubber(select_rules(only=["email"]))
    out, _ = scrubber.scrub_text("a@example.com " + "sk-abcdefg" + "hijklmnopq" + "rstuvwxyz01")
    assert out.startswith("[EMAIL_1] sk-abc")
