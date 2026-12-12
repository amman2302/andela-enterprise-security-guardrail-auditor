# Security and quality review (v0.9)

Date: 2026-12-12. Scope: `auditor/`, `dashboard/`, configuration, samples and tests.
This is an engineering review of an assessment MVP, not a penetration test or a certification.

## How to reproduce

```powershell
.\tasks.ps1 lint       # ruff format --check, ruff check, mypy --strict, import-linter
.\tasks.ps1 security   # bandit, pip-audit
.\tasks.ps1 coverage   # pytest with branch coverage, fails under 80%
```

`pre-commit` hooks (`.pre-commit-config.yaml`) run the same tools plus `detect-secrets`
against `.secrets.baseline`; they need a git repository (`git init`) to run.

## Tools and results

| Check | Tool | Result |
|---|---|---|
| Formatting / lint | ruff 0.17 (only formatter; black not used) | clean |
| Types | mypy `--strict` on `auditor/` (and on `dashboard/` ad hoc) | clean |
| Architecture | import-linter (3 contracts) + AST test | clean |
| Static security | bandit 1.9 on `auditor/`, `dashboard/` | 2 findings fixed, 0 open |
| Dependencies | pip-audit 2.10 (PyPI advisory data) | no known vulnerabilities |
| Secrets | detect-secrets 1.5, all files | 13 hits, all reviewed: placeholders or deliberate test fixtures (`.secrets.baseline`) |
| Tests | pytest + pytest-cov, branch coverage | see the report in the thread / `.\tasks.ps1 coverage` |

## Findings fixed in this pass

| # | Area | Finding | Fix | Regression test |
|---|---|---|---|---|
| 1 | Upload limits | A chunked upload without `Content-Length` was fully parsed and spooled to disk by the multipart parser before the 5 MB check ran, so a very large stream could exhaust disk or time. | `_BodySizeGuard` is now pure ASGI: it rejects an oversized declared length before reading and counts streamed bytes, aborting with a structured 413 once over the limit. | `tests/integration/api/test_hardening.py` |
| 2 | Secrets | `ApiConfig.api_key` was a plain dataclass field, so the key would appear if the config object were logged. | Field excluded from `repr`; settings already use `SecretStr`. | `test_api_key_never_appears_in_reprs` |
| 3 | Robustness | The policy engine used `assert` for a runtime guarantee (removed under `python -O`). | Explicit `RuntimeError`. | existing policy tests |
| 4 | Static analysis | Bandit B105 false positive on the dashboard's gate label. | Code restructured; no `nosec` needed. | dashboard tests |
| 5 | Test gaps | Dashboard UI script was 13% covered; safe file reading 67%. | Streamlit AppTest renders every section against the real API in-process; direct tests for the file-reading guard. | `tests/unit/dashboard/test_app_render.py`, `tests/unit/parsers/test_safe_io.py` |

## Review of security-sensitive paths

| Path | Status | Evidence |
|---|---|---|
| Safe YAML | OK. CloudFormation uses `CfnSafeLoader(yaml.SafeLoader)` with intrinsic tags and an alias cap; policy and scoring use `yaml.safe_load`; unknown tags are rejected. A pre-commit hook blocks `yaml.load`/`unsafe_load`/`full_load`. | parser and policy tests |
| ZIP extraction | OK. Traversal (`..`, absolute, drive letters, backslashes), symlinks, encrypted entries, nested archives, unsupported files, entry count, ratio and expanded size are rejected; reads are bounded. | `test_api.py` zip tests |
| Upload limits | Fixed (finding 1). Declared length, streamed length and per-file read are all capped. | `test_hardening.py`, `test_api.py` |
| Temporary files | OK. Each scan uses a fresh `mkdtemp` directory removed in `finally`, on success and failure; `UploadFile`s are closed. | `test_temporary_directories_are_always_removed` |
| Exception messages | OK. One error envelope; unexpected errors return a generic 500; parser errors contain no file content; database errors are translated without SQL. | `test_unexpected_errors_are_generic`, parser and repository tests |
| Secret redaction | OK. Parsers redact secret-like values before resources leave the parser; findings carry metadata only. Tests assert the fake password never appears in API JSON, SARIF, CLI output or the dashboard. | `test_secret_safety.py`, API/CLI/dashboard tests |
| CORS | OK. Explicit origin list, no wildcard (refused at start-up), no credentials, `GET`/`POST` only. | `test_cors_allows_only_the_dashboard` |
| API key | OK, with finding 2 fixed. Optional, 16+ characters, constant-time comparison, `SecretStr` in settings, never logged, never hardcoded; `/health` reveals only whether auth is on. | `test_api_key_auth` |
| Embedded credentials | OK. No real credentials in the repository. The only secret-like strings are the documented fake password in insecure samples, AWS's published example key ID, and placeholders such as `change-me`. | `.secrets.baseline` |
| Dashboard and CLI boundaries | OK. Both talk to the REST API only; tests check neither imports persistence code. | `test_clients.py`, `test_cli.py` |

## Known exclusions and limits

- Coverage measures `auditor/` and `dashboard/`. `scripts/` (doc generators, thin wrappers) is
  not measured. Lines under `if TYPE_CHECKING:` and `if __name__ == "__main__":` are excluded.
- mypy runs strictly on `auditor/` (the configured package). `dashboard/` passes when checked
  manually but is not in the default mypy target; tests are not type-checked.
- `pip-audit` checks the installed environment against public advisories; it cannot find
  unpublished issues. On this machine it needed the Windows certificate store exported to a
  CA bundle because of TLS interception.
- `detect-secrets` and `pre-commit` need a git repository for the hook workflow; the scan
  itself was run with `--all-files`.
- Production authentication, RBAC, rate limiting and audit logging remain future hardening
  (see `LIMITATIONS.md`).
