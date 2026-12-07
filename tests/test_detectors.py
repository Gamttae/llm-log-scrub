"""Detection rules: what each pattern catches and what it must leave alone."""

import pytest

from llm_log_scrub.detectors import (
    BUILTIN_RULES,
    RULE_BY_NAME,
    check_rule_names,
    find_matches,
    label_from_name,
    make_custom_rule,
    select_rules,
)


def labels(text, rules=None):
    return [(match.label, match.value) for match in find_matches(text, rules or BUILTIN_RULES)]


# Token fixtures are assembled at runtime so that secret scanners on a hosting
# service do not flag this file; they are invented values, not live credentials.
STRIPE_LIVE = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc"
STRIPE_RESTRICTED = "rk_" + "test_" + "51H8xQ2abcDEFghiJKLmnoPQRs"
SLACK_HOOK = (
    "https://hooks.slack.com" + "/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX"
)


@pytest.mark.parametrize(
    "token,label",
    [
        ("sk-abcdefgh" + "ijklmnopqrst" + "uvwxyz012345", "OPENAI_KEY"),
        ("sk-proj-Q7dY3xk9LmNoP2sT5vW8zA1bC4eF6gH0jK2lM", "OPENAI_KEY"),
        ("sk-ant-api03" + "-AbCdEfGhIjK" + "lMnOpQrStUvWx", "ANTHROPIC_KEY"),
        ("ghp_16C7e42F2" + "92c6912E7710c" + "838347Ae178B4a", "GITHUB_TOKEN"),
        ("gho_16C7e42F2" + "92c6912E7710c" + "838347Ae178B4a", "GITHUB_TOKEN"),
        ("github_pat_11AB" + "CDEFG0123456789_" + "abcdefghijklmnop", "GITHUB_TOKEN"),
        ("AKIAIO" + "SFODNN7" + "EXAMPLE", "AWS_ACCESS_KEY"),
        ("xoxb-12345" + "6789012-ab" + "cdefghijkl", "SLACK_TOKEN"),
        (STRIPE_LIVE, "STRIPE_KEY"),
        (STRIPE_RESTRICTED, "STRIPE_KEY"),
        ("AIzaSyD-12345" + "67890abcdefgh" + "ijklmnopqrstu", "GOOGLE_API_KEY"),
    ],
)
def test_provider_keys(token, label):
    found = labels("the key is %s ok" % token)
    assert found == [(label, token)]


def test_publishable_stripe_key_is_not_a_secret():
    assert labels("pk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc") == []


def test_aws_secret_access_key_assignment():
    text = "aws_secret_access_key" + " = wJalrXUtnFEMI/K7MD" + "ENG/bPxRfiCYEXAMPLEKEY"
    assert labels(text) == [("AWS_SECRET_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")]


def test_slack_webhook():
    assert [label for label, _ in labels(SLACK_HOOK)] == ["SLACK_WEBHOOK"]


def test_jwt_is_one_finding():
    token = (
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ."
        "dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    )
    assert labels("jwt=%s" % token) == [("JWT", token)]


def test_bearer_header():
    found = labels("Authorization: Bearer abcdefghijklmnop12345")
    assert found == [("BEARER_TOKEN", "Bearer abcdefghijklmnop12345")]


def test_api_key_header():
    found = labels("x-api-key: 0123456789abcdef")
    assert [label for label, _ in found] == ["API_KEY"]


def test_email_addresses():
    found = labels("write to minji.kim+logs@mail.example.co.uk please")
    assert found == [("EMAIL", "minji.kim+logs@mail.example.co.uk")]


def test_url_credentials_reported_once():
    found = labels("postgres://app_user:hunter2hunter2@db.internal:5432/analytics")
    assert found == [("URL_CREDENTIALS", "app_user:hunter2hunter2")]


def test_ipv4_address():
    assert labels("proxy 203.0.113.42 seen") == [("IPV4", "203.0.113.42")]


@pytest.mark.parametrize("text", ["999.1.1.1", "10.0.0.256", "1.2.3", "4.5.6.7.8"])
def test_ipv4_invalid_is_ignored(text):
    assert labels("value %s here" % text) == []


def test_ipv6_addresses():
    found = labels("from 2001:db8::1f and fe80::1 and ::1 today")
    assert [value for _, value in found] == ["2001:db8::1f", "fe80::1", "::1"]
    assert {label for label, _ in found} == {"IPV6"}


def test_times_and_mac_addresses_are_not_ipv6():
    assert labels("at 12:30:45 from aa:bb:cc:dd:ee:ff") == []


def test_phone_numbers():
    assert labels("call +82 10-2345-6789 now") == [("PHONE", "+82 10-2345-6789")]
    assert labels("010-1234-5678") == [("PHONE", "010-1234-5678")]
    assert labels("ring +1 (555) 123-4567 today") == [("PHONE", "+1 (555) 123-4567")]


@pytest.mark.parametrize(
    "text",
    ["2026-12-07", "on 2026.12.07", "at 12:30:45", "version 1.2.3", "id 12345678901234567890"],
)
def test_dates_versions_and_ids_are_not_phones(text):
    assert labels(text) == []


def test_private_key_block_across_lines():
    text = (
        "before\n" + "-----BEGIN" + " RSA PRIVA" + "TE KEY-----" + "\nMIIEowIBAAKCAQEA\n"
        "-----END RSA PRIVATE KEY-----\nafter"
    )
    found = labels(text)
    assert len(found) == 1
    assert found[0][0] == "PRIVATE_KEY"
    assert found[0][1].startswith("-----BEGIN" + " RSA PRIVA" + "TE KEY-----")
    assert found[0][1].endswith("-----END RSA PRIVATE KEY-----")


@pytest.mark.parametrize(
    "text",
    [
        "password=hunter2hunter2",
        'password: "hunter2hunter2"',
        "client_secret = abcd1234efgh5678",
        "auth_token: 99887766aabbccdd",
    ],
)
def test_generic_secret_assignments(text):
    assert [label for label, _ in labels(text)] == ["SECRET"]


def test_short_generic_value_is_left_alone():
    assert labels("password=short") == []


def test_plain_text_has_no_findings():
    text = "The model answered in 3 turns and returned 200 tokens for session 12."
    assert labels(text) == []


def test_matches_are_sorted_by_position():
    text = "mail a@example.com then 10.1.2.3 then b@example.org"
    found = find_matches(text, BUILTIN_RULES)
    assert [match.start for match in found] == sorted(match.start for match in found)
    assert [match.label for match in found] == ["EMAIL", "IPV4", "EMAIL"]


def test_empty_text_returns_no_matches():
    assert find_matches("", BUILTIN_RULES) == []


def test_disable_removes_a_rule():
    rules = select_rules(disabled=["email"])
    assert labels("a@example.com 10.1.2.3", rules) == [("IPV4", "10.1.2.3")]


def test_disable_accepts_labels_case_insensitively():
    rules = select_rules(disabled=["EMAIL"])
    assert labels("a@example.com", rules) == []


def test_only_keeps_the_named_rules():
    rules = select_rules(only=["email"])
    assert labels("a@example.com " + "sk-abcdefg" + "hijklmnopq" + "rstuvwxyz01", rules) == [
        ("EMAIL", "a@example.com")
    ]


def test_select_rules_rejects_empty_selection():
    with pytest.raises(ValueError):
        select_rules(only=["nope"])


def test_check_rule_names_reports_unknown_names():
    assert check_rule_names(["email", "ghost", "IPV4"]) == ["ghost"]


def test_custom_pattern_rule():
    rules = select_rules(custom=[r"EMPLOYEE_ID=EMP-\d{5}"])
    assert labels("badge EMP-12345 and EMP-999", rules) == [("EMPLOYEE_ID", "EMP-12345")]


def test_custom_pattern_without_equals_is_rejected():
    with pytest.raises(ValueError):
        make_custom_rule("EMP-\\d{5}")


def test_custom_pattern_with_bad_regex_is_rejected():
    with pytest.raises(ValueError) as excinfo:
        make_custom_rule("BAD=(unclosed")
    assert "not a valid regex" in str(excinfo.value)


def test_custom_pattern_with_empty_body_is_rejected():
    with pytest.raises(ValueError):
        make_custom_rule("BAD=")


def test_label_from_name_normalises():
    assert label_from_name("employee id") == "EMPLOYEE_ID"
    assert label_from_name("2fa-code") == "X_2FA_CODE"


def test_rule_names_are_unique():
    names = [rule.name for rule in BUILTIN_RULES]
    assert len(names) == len(set(names))
    assert RULE_BY_NAME["email"].label == "EMAIL"


def test_only_accepts_the_api_key_alias():
    rules = select_rules(only=["api_key"])
    assert [rule.name for rule in rules] == ["api_key_header"]
    assert labels("x-api-key: abcd1234efgh5678", rules) == [
        ("API_KEY", "x-api-key: abcd1234efgh5678")
    ]


def test_only_accepts_labels_and_aliases_together():
    rules = select_rules(only=["API_KEY", "EMAIL", "jwt"])
    assert [rule.name for rule in rules] == ["jwt", "api_key_header", "email"]


def test_disable_accepts_the_secret_label():
    # Regression: SECRET is the label of generic_secret; resolving names must not drop it.
    rules = select_rules(disabled=["SECRET"])
    assert "generic_secret" not in [rule.name for rule in rules]


def test_disable_accepts_the_api_key_alias():
    rules = select_rules(disabled=["api_key"])
    assert "api_key_header" not in [rule.name for rule in rules]


def test_check_rule_names_accepts_aliases_and_labels():
    assert check_rule_names(["api_key", "SECRET", "EMAIL"]) == []
