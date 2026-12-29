# Status

| item | status | evidence |
| --- | --- | --- |
| Secret scanner, standard library only | done | `leakcheck/`, ten documented rules |
| Redaction and stable fingerprints | done | findings are redacted and allowlistable |
| SARIF output for code scanning | done | `--format sarif` |
| Tests and CI | done | `tests/`, `.github/workflows/ci.yml` |

## Mastery

| level | state | evidence |
| --- | --- | --- |
| Uploaded | done | this repository |
| Explained | done | the README states each rule, its severity and why placeholders are ignored |
| Practiced | done | run over real trees and staged changes, tested in CI |
| Mastered | **not claimed** | would need a measured false-positive and false-negative rate over a corpus of real repositories |
