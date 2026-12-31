# leakcheck

**Finds secrets in a repository before they are pushed.**

A leaked key is not a bug you fix later, it is a key you revoke. `leakcheck` scans a working tree, or only the files staged for the next commit, for credentials: cloud keys, tokens, private key blocks, database URLs with passwords, and high-entropy strings assigned to names like `api_key`. Findings are redacted, stable enough to allowlist, and printable as SARIF so GitHub code scanning can show them.

Python 3.9+, standard library only, no network calls, no telemetry.

[![ci](https://github.com/YoussefAxiom/leakcheck/actions/workflows/ci.yml/badge.svg)](https://github.com/YoussefAxiom/leakcheck/actions/workflows/ci.yml)

## Why there is no live demo

`leakcheck` is a command-line tool: it reads a repository on disk and exits non-zero when it finds a secret. There is no HTTP API to host, so the honest demo is the command itself - see [Use it](#use-it) and the recorded run in [A real run](#a-real-run) below.

## Why it exists

The expensive failure is not a clever attack, it is a `config.py` with a live AWS key committed at 2am and pushed to a public repository three minutes later. A scanner that runs in a second and exits non-zero is the difference between rotating one key and rotating every key.

## What it checks

| rule | what it matches | severity |
| --- | --- | --- |
| `aws-access-key-id` | `AKIA`/`ASIA` + 16 uppercase alphanumerics | high |
| `aws-secret-access-key` | a 40-character value assigned to an AWS secret key name | high |
| `github-token` | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` tokens | high |
| `slack-token` | `xoxb-`, `xoxp-`, `xoxa-`, `xoxr-`, `xoxs-` | high |
| `google-api-key` | `AIza` + 35 characters | high |
| `stripe-live-key` | `sk_live_` keys | high |
| `private-key-block` | `-----BEGIN … PRIVATE KEY-----` | high |
| `jwt` | three base64url segments starting with `eyJ` | medium |
| `database-url-with-password` | `postgres://`, `mysql://`, `mongodb://`, `redis://` with a password | high |
| `high-entropy-secret` | a value of 20+ characters with Shannon entropy ≥ 4.0 assigned to a name like `api_key`, `token`, `secret`, `password` | medium |

Placeholders are ignored on purpose (`your_api_key_here`, `xxxxxxxx`, `${GITHUB_TOKEN}`, `changeme`, `<...>`, `%()s`), because a scanner that cries wolf on every template gets switched off.

## Use it

```bash
python -m pip install -e .
leakcheck .                        # scan the current tree
leakcheck --staged                 # only what is staged (pre-commit hook)
leakcheck src/ config/ --format json
leakcheck . --format sarif > leakcheck.sarif
```

Exit codes:

| Code | Meaning |
| --- | --- |
| `0` | the scan ran and found nothing at or above the `--fail-on` severity (default `high`) |
| `1` | the scan ran and found at least one finding at or above that severity |
| `2` | the scan itself failed: git failed, the path does not exist, or **zero files were scanned** |

`--fail-on low|medium|high` sets the threshold (`high` by default, so the exit code is what it always was).
A scan that read zero files exits `2` rather than `0`: "scanned 0 files, 0 findings" is what a scan of the
wrong directory looks like, and a security tool must never print that as a pass.

A pre-commit hook:

```bash
printf '#!/bin/sh\nexec leakcheck --staged --fail-on medium\n' > .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit
```

A hook should fail on `medium` too: a high-entropy secret that no pattern names is still a secret, and a
hook that only stops `high` lets it through. Pass the repository explicitly (`--staged "$(git rev-parse
--show-toplevel)"`) if the hook may run from anywhere other than the repository root.

### Allowlisting

`.leakcheck-ignore` takes one entry per line: a path (`tests/fixtures/dirty/config.py`), a path with a rule (`config.py:github-token`), or the fingerprint printed next to a finding (`b5565c116f58f9f0`). Fingerprints are a hash of path + rule + secret, so they survive line moves and stay valid only for that exact value.

This repository ships a `.leakcheck-ignore` that exempts `tests/test_leakcheck.py`, because that file is full of the fake
secrets the rules are meant to catch. CI scans the whole tree (`leakcheck . --exclude 'tests/fixtures/**'`), so an
accidental secret anywhere else still fails the build, while the fixture tree keeps being scanned on purpose by its own
step, which expects exit code 1.

## A real run

Against the fixture that ships with the repository:

```
$ leakcheck tests/fixtures/dirty
HIGH   config.py:2:22  aws-access-key-id  AKIA************MPLE
       AWS access key id (fingerprint b5565c116f58f9f0)
HIGH   config.py:3:17  github-token  ghp_********************************wxyz
       GitHub token (fingerprint d01c77dde6a21517)
HIGH   config.py:4:17  database-url-with-password  post******************************************/app
       Database URL containing a password (fingerprint b9665e32963e2d63)
MEDIUM config.py:5:12  high-entropy-secret  Xk9f************************D0gA
       high-entropy value assigned to 'api_key' (fingerprint 1de489b8ccda11a1)

scanned 2 files (0.4 KiB), skipped 0; 4 finding(s), 3 high severity
$ echo $?
1
```

Against two real repositories on the same machine (the C++ stress tester and the URL shortener from my GitHub):

```
$ leakcheck ~/projects/cpp-stress-lab ~/projects/shortlink-api --exclude 'build/*'
scanned 36 files (100.4 KiB), skipped 2; 0 finding(s), 0 high severity
$ echo $?
0
```

The matches are redacted in every output format, including JSON and SARIF: the report shows enough to find the line, never enough to use the key.

## Design notes

- **One pass per file, cheap rules.** Regex patterns first, then the entropy check only on assignments whose name looks like a credential. Files over 2 MiB and binary suffixes are skipped, and `.git`, `node_modules`, `venv`, `dist`, `build` are never walked.
- **Redaction is the default, not an option.** `Finding.match` is built by `redact()`, which keeps four characters at each end. A test asserts the JSON output never contains the full secret.
- **Fingerprints instead of line numbers.** Allowlisting by line number breaks the moment someone adds an import above it.
- **SARIF 2.1.0 output** with `partialFingerprints`, so GitHub code scanning deduplicates findings across pushes.
- **No network.** Nothing is checked against a live API; this is a local, deterministic scan you can run in CI on every commit.

## Tests

```bash
python -m unittest discover -s tests -v    # 26 tests
```

Covered: each pattern rule, placeholder suppression, plain text that must not match, entropy maths, redaction, the dirty and clean fixtures, allowlisting by path, by path+rule and by fingerprint, exclude globs, the three report formats including SARIF structure, the CLI exit codes, and staged-only scanning inside a throwaway git repository. CI runs the suite on Python 3.10 and 3.12, asserts the dirty fixture exits `1`, asserts the tool's own source tree is clean, and validates the SARIF output.

## License

MIT

---

## بالعربي

**أداة بتلاقي المفاتيح والأسرار قبل ما تترفع على المستودع.**

المفتاح اللي بيتسرب مش باج بتصلحه بعدين — هو مفتاح بتلغيه. الأداة دي بتفحص مجلد المشروع، أو الملفات المرحّلة (staged) بس قبل الكوميت، وبتدوّر على: مفاتيح AWS، توكنات GitHub وSlack وGoogle وStripe، بلوكات المفاتيح الخاصة، روابط قواعد بيانات فيها باسورد، وأي نص عالي العشوائية متسند لاسم زي `api_key`.

**المميزات**

- القيم الحساسة بتتغطى في كل أشكال المخرجات (نص، JSON، SARIF) — بتشوف مكان المشكلة مش المفتاح نفسه.
- استثناء الـplaceholders (`your_api_key_here`، `xxxx`، `${TOKEN}`) عشان الأداة متبقاش ضوضاء وتتبطّل.
- قائمة استثناءات `.leakcheck-ignore` بالمجلد أو بالـrule أو بالـfingerprint (هاش من المسار + القاعدة + القيمة)، فالأسطر بتتحرك والاستثناء بيفضل صح.
- مخرجات SARIF 2.1.0 تتنشر على GitHub code scanning، وكود خروج واضح: `0` نضيف، `1` فيه خطر، `2` الفحص نفسه فشل.
- تشتغل كـpre-commit hook في ثانية، من غير إنترنت ولا مكتبات خارجية.

**مثال حقيقي** على مجلد فيه أسرار مزيفة (fixtures):

```
$ leakcheck tests/fixtures/dirty
HIGH   config.py:2:22  aws-access-key-id  AKIA************MPLE
HIGH   config.py:3:17  github-token  ghp_********************************wxyz
HIGH   config.py:4:17  database-url-with-password  post******************************************/app
MEDIUM config.py:5:12  high-entropy-secret  Xk9f************************D0gA
scanned 2 files (0.4 KiB), skipped 0; 4 finding(s), 3 high severity
$ echo $?
1
```

وعلى مشروعين حقيقيين (cpp-stress-lab وshortlink-api): **36 ملف، صفر نتائج**.

**الاختبارات:** ٣٣ اختبار (`python -m unittest discover -s tests -v`) بيغطّوا كل قاعدة، والاستثناءات، والـentropy، والـredaction، والتلات أشكال مخرجات، وأكواد الخروج، وفحص الـstaged جوه مستودع git مؤقت.

## License

MIT

## Interview question

**Why is a provider token prefix a high-severity rule while a high-entropy string is only medium?**

Because the false-positive rate decides whether the tool survives contact with a team. A prefix like `ghp_` or `AKIA` plus the right length is close to deterministic, so it fails the build; entropy alone also fires on hashes, test fixtures and base64 blobs, so it warns at medium and does not block. A scanner that blocks on noise gets switched off, and a switched-off scanner finds nothing.
