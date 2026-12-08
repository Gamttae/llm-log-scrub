# llm-log-scrub

A prompt trace is a log file that contains everything: the customer's email, the API key a
tool call leaked into the context, the internal IP a retry came from. The moment you share
that trace to debug a model, paste it into a ticket, or commit it as a test fixture, all of it
goes with it. **llm-log-scrub** finds those spans and replaces them before the file leaves your
machine — one command, standard library only, no upload, no dependency to audit.

```bash
pip install llm-log-scrub
# or, without pip (needs Python 3.9+ on PATH):
npx llm-log-scrub
```

## What it does

```console
$ llm-log-scrub examples/sample_trace.jsonl
{"ts": "2026-05-02T09:14:03Z", "level": "info", "request": {"model": "gpt-4.1-mini", "messages": [{"role": "user", "content": "Hi, I am Minji Kim, reach me at [EMAIL_1] or [PHONE_1]."}]}, "usage": {"prompt_tokens": 31, "completion_tokens": 12}}
{"ts": "2026-05-02T09:14:05Z", "level": "debug", "request": {"headers": {"Authorization": "Bearer [JWT_1]"}, "note": "proxy seen from [IPV4_1] and [IPV6_1]"}}
{"ts": "2026-05-02T09:14:07Z", "level": "info", "response": {"id": "resp_01", "output": [{"role": "assistant", "content": "Sure, I used my key [OPENAI_KEY_1] to check that."}]}}
{"ts": "2026-05-02T09:14:09Z", "level": "error", "message": "upstream failed", "context": {"db": "postgres://[URL_CREDENTIALS_1]@db.internal:5432/analytics", "region": "eu-west-1", "retries": 3}}
```

Every line above is still valid JSON, the keys are untouched, and the model's answer is still
the model's answer — only the sensitive spans changed. The same run with a report of what it
found and where:

```console
$ llm-log-scrub --report examples/sample_trace.jsonl > clean.jsonl
FILE                         LINE  COL  TYPE                             RULE             SHA256
examples/sample_trace.jsonl     1    -  $.request.messages[0].content    email            bd299f4c
examples/sample_trace.jsonl     1    -  $.request.messages[0].content    phone            313d52f5
examples/sample_trace.jsonl     2    -  $.request.headers.Authorization  jwt              98efe54b
examples/sample_trace.jsonl     2    -  $.request.note                   ipv4             17af1cf3
examples/sample_trace.jsonl     2    -  $.request.note                   ipv6             f4d17b8a
examples/sample_trace.jsonl     3    -  $.response.output[0].content     openai_key       073c54c4
examples/sample_trace.jsonl     4    -  $.context.db                     url_credentials  61c26b85

7 findings (EMAIL 1, IPV4 1, IPV6 1, JWT 1, OPENAI_KEY 1, PHONE 1, URL_CREDENTIALS 1)
```

The report carries a SHA-256 prefix instead of the value, so you can tell two hits apart
without copying the secret into the ticket.

## Quick start

Python 3.9 or newer, no runtime dependencies. Or run it from a checkout without installing:
`python -m llm_log_scrub --report trace.jsonl`.

```bash
llm-log-scrub trace.jsonl                          # redact to stdout
llm-log-scrub trace.jsonl -o trace.clean.jsonl     # redact into a file
llm-log-scrub --report trace.jsonl                 # same, with a report on stderr
llm-log-scrub --check traces/                      # CI gate: exit 2 if anything is found
cat trace.jsonl | llm-log-scrub                    # stdin works too
```

Scrubbed content goes to **stdout**; the report goes to **stderr**, so redirection and pipes
keep working the way you expect.

### Three modes

| Mode | What it does | When |
| --- | --- | --- |
| redact (default) | Replaces each entity with `[EMAIL_1]`, `[OPENAI_KEY_1]`, numbered per type and reused for repeated values | Sharing a trace, attaching it to a ticket |
| `--pseudonymize` | Replaces it with a stable token `<EMAIL_3473>` derived from `sha256(salt + type + value)` | Comparing two logs, or keeping a multi-turn conversation readable |
| `--check` | Writes nothing and exits 2 when a hit exists | A pre-commit hook or CI step |

`--pseudonymize` keeps an entity consistent across a whole conversation: the same person's
address in turn 1 and turn 9 becomes the same token, so the transcript still reads as one
conversation. Pass `--salt <secret>` when a stable token for a low-entropy value such as an
email address should not be guessable by hashing candidates offline.

```console
$ llm-log-scrub --pseudonymize --salt team-a trace.jsonl
... "content": "Hi, I am Minji Kim, reach me at <EMAIL_3473> or <PHONE_585f>." ...
```

`--style typed` gives type-only tokens (`[REDACTED:EMAIL]`) when numbering would be noise.

## What it detects

Run `llm-log-scrub --list-rules` for the live list.

| Rule | Token | Matches |
| --- | --- | --- |
| `private_key` | `PRIVATE_KEY` | PEM block from `-----BEGIN ... PRIVATE KEY-----` to its END line |
| `jwt` | `JWT` | `eyJ...` three-segment JSON Web Token |
| `url_credentials` | `URL_CREDENTIALS` | `user:password` inside `scheme://user:pass@host` |
| `bearer_token` | `BEARER_TOKEN` | `Authorization: Bearer <token>` |
| `api_key_header` | `API_KEY` | `x-api-key:`, `api-key:` header values |
| `anthropic_key` | `ANTHROPIC_KEY` | `sk-ant-...` |
| `openai_key` | `OPENAI_KEY` | `sk-...`, `sk-proj-...`, `sk-svcacct-...` |
| `github_token` | `GITHUB_TOKEN` | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_` |
| `aws_access_key` | `AWS_ACCESS_KEY` | `AKIA`/`ASIA`/`ABIA`/`ACCA` + 16 characters |
| `aws_secret_key` | `AWS_SECRET_KEY` | `aws_secret_access_key = <40 characters>` |
| `slack_token` | `SLACK_TOKEN` | `xoxb-`, `xoxp-`, `xoxa-`, `xoxs-`, ... |
| `slack_webhook` | `SLACK_WEBHOOK` | `https://hooks.slack.com/services/...` |
| `stripe_key` | `STRIPE_KEY` | `sk_live_`, `sk_test_`, `rk_live_`, `rk_test_` |
| `google_api_key` | `GOOGLE_API_KEY` | `AIza` + 35 characters |
| `generic_secret` | `SECRET` | `password=`, `api_key:`, `client_secret =`, `auth_token:`, ... |
| `email` | `EMAIL` | Email address |
| `ipv6` | `IPV6` | IPv6 address, validated with `ipaddress` |
| `ipv4` | `IPV4` | IPv4 address, octets validated |
| `phone` | `PHONE` | 9-15 digit numbers with separators, international prefix optional (`--disable phone` when order IDs share the shape) |

Specific rules claim their text first: an Anthropic key is reported once as `ANTHROPIC_KEY`,
not again as an OpenAI key, and the `user:pass` in a URL is not re-reported as an email
address.

Add your own detector with `--pattern NAME=REGEX` (repeatable), turn rules off with
`--disable`, or run nothing but a few with `--only`. Names and labels both work:

```bash
llm-log-scrub --pattern 'EMPLOYEE_ID=EMP-\d{5}' --pattern 'CASE_NO=CS-\d{8}' trace.log
llm-log-scrub --only email,ipv4 trace.jsonl
llm-log-scrub --disable generic_secret trace.jsonl     # fewer false positives on prose
```

### When a rule is too broad: phone numbers vs order numbers

`phone` matches any 9–15 digit run that carries a separator, and that is exactly the shape
of order numbers, trace IDs, ticket numbers and timestamps such as `20260502-091403`. On a
trace full of order IDs it fires on every line, which hides the hits that matter.

```console
$ llm-log-scrub orders.jsonl
order 1234-5678-9012 shipped          # becomes: order [PHONE_1] shipped
```

Keep everything else and turn `phone` off:

```bash
llm-log-scrub --disable phone --report orders.jsonl > orders.clean.jsonl
```

Or run only the rules this file needs — the ones that match a secret or an address shape
rather than an arbitrary number:

```bash
llm-log-scrub --only api_key,email,jwt --report tickets.log > tickets.clean.log
```

And the same narrowing in a CI gate, so an order number cannot fail the build but an API
key still can:

```bash
llm-log-scrub --check --only api_key,email,jwt traces/
```

`--only` / `--disable` take rule names or labels (case-insensitive), comma separated;
`api_key` is shorthand for `api_key_header`. Custom `--pattern` rules are always kept, even
under `--only`. Start with `--report` to see which rule actually fires on your file, then
narrow to that list; the report's `RULE` column is the name to pass.

## Structured logs stay structured

`.jsonl`, `.ndjson` and `.json` inputs are parsed, and **only string values** are rewritten —
recursively, through objects and arrays — so the line is still valid JSON and the schema still
matches the consumer. Positions are reported as a JSON path (`$.messages[0].content`) instead
of a column. A `.jsonl` line that is not valid JSON is scrubbed as plain text instead of being
dropped, because a broken line is exactly where a stray secret likes to sit. Use `--raw` to
skip parsing entirely, and `--as text|jsonl|json` to override the guess made from the
extension.

Anything else (`.log`, `.txt`, `-`, a directory of them) is treated as text, line by line, with
line and column numbers in the report. `.gz` and `.jsonl.gz` inputs are decompressed on the
fly.

## Reports and CI

`--report` prints a table; `--format json` prints a machine-readable report; `--report-file`
writes it to a path. `--check` always prints the report unless `--quiet` is given.

```console
$ llm-log-scrub --check --format json examples/sample_trace.jsonl
{
  "tool": "llm-log-scrub",
  "schema": 1,
  "mode": "redact",
  "style": "numbered",
  "clean": false,
  "total": 7,
  "counts": {"EMAIL": 1, "IPV4": 1, "IPV6": 1, "JWT": 1, "OPENAI_KEY": 1, "PHONE": 1,
             "URL_CREDENTIALS": 1},
  "findings": [
    {"source": "examples/sample_trace.jsonl", "line": 1, "column": null,
     "path": "$.request.messages[0].content", "type": "EMAIL", "rule": "email",
     "length": 21, "sha256_8": "bd299f4c"}
  ]
}
$ echo $?
2
```

Exit codes are stable enough to script against:

| Code | Meaning |
| --- | --- |
| 0 | success; with `--check`, nothing sensitive was found |
| 1 | usage or input error (bad regex, unknown rule, unreadable file, invalid JSON) |
| 2 | `--check` found something |

A pre-commit hook:

```bash
#!/bin/sh
llm-log-scrub --check --quiet traces/ fixtures/ || {
  echo "sensitive data in the traces above; run llm-log-scrub to redact them"
  exit 1
}
```

## Library use

```python
from llm_log_scrub import Scrubber, select_rules

scrubber = Scrubber(select_rules(), mode="pseudonymize", salt="team-a")
text, findings = scrubber.scrub_text("write to minji.kim@example.com")
# text     -> "write to <EMAIL_3473>"
# findings -> [Finding(label='EMAIL', rule='email', line=1, column=10, length=21, ...)]

document, findings = scrubber.scrub_document({"messages": [{"content": "10.1.2.3"}]})
# document -> {"messages": [{"content": "<IPV4_78d1>"}]}
```

## Development

```bash
git clone https://github.com/Gamttae/llm-log-scrub.git
cd llm-log-scrub
pip install -e ".[dev]"
python -m pytest           # 133 tests
ruff check .
```

The example trace used above is `examples/sample_trace.jsonl` and contains only invented
values.

## Caveats and limits

- **Patterns, not semantics.** A secret with no recognisable shape — a bare password, a
  customer name, a pasted private note — is not detected. `--pattern` is the escape hatch, and
  a second pair of eyes is still worth it before publishing a log.
- **Object keys are never rewritten.** That keeps JSON schemas intact, but a key that is itself
  sensitive (for example an email address used as a dictionary key) stays in place.
- **Version-like strings can look like IPs.** `1.2.3.4` is a valid IPv4 address and is redacted;
  this detector is the noisiest one on prose and source code, so `--disable ipv4` is a normal
  choice when scrubbing changelogs.
- **Order numbers can look like phone numbers.** `phone` accepts any 9–15 digit run with
  separators, so IDs and timestamps of that shape match too. `--disable phone` or
  `--only api_key,email,jwt` narrows the run; see
  [When a rule is too broad](#when-a-rule-is-too-broad-phone-numbers-vs-order-numbers).
- **PEM bodies are only covered with their header.** A private key is masked as one block when
  both the BEGIN and END lines are present; a truncated fragment without them is not.
- **Redaction is one-way, pseudonyms are not encryption.** With the default empty salt, a token
  can be reproduced by hashing candidate addresses, so low-entropy values stay guessable; pass
  `--salt` and keep it secret when that matters.
- **Whole input is held in memory**, so a multi-gigabyte trace is not the target. Split it or
  process it per file.
- **JSON is re-serialised.** Formatting inside a `.json`/`.jsonl` document is normalised (key
  order and types are preserved, whitespace and escapes may change). Text inputs are
  byte-for-byte identical apart from the replaced spans, including CRLF line endings and
  non-UTF-8 bytes.
- **Not a compliance tool.** It reduces accidental exposure; it does not certify a log as free
  of personal data.

## License

MIT
