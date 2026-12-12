# Security

This document describes what the Guardrail Auditor protects, where its trust boundaries are,
how to use it safely, and what it does **not** do. It is an assessment MVP: it has been
reviewed and tested (see [SECURITY_REVIEW.md](SECURITY_REVIEW.md)) but is **not** certified
for production use.

## What the tool is

A **static, offline** analyser. It reads Terraform and CloudFormation files, evaluates them
against rules, and reports findings with recommendations. It never:

- connects to a cloud provider, uses cloud credentials, or calls `terraform` / `aws` binaries;
- executes, evaluates or imports the files it scans;
- applies a suggested fix or modifies any scanned file;
- sends scanned content anywhere other than its own API and database.

## Trust boundaries

```mermaid
flowchart LR
    U["User / CI runner"] -->|"files, ZIP (untrusted)"| API
    B["Browser"] -->|"HTTP"| D["Dashboard (Streamlit)"]
    D -->|"REST + optional X-API-Key"| API["REST API (FastAPI)"]
    CLI["guardrail CLI"] -->|"local files"| CORE
    CLI -->|"push: REST"| API
    API --> CORE["Core: parsers → policy engine → scorer"]
    CORE --> DB[("SQLite / PostgreSQL<br/>findings metadata")]
    R["rules/*.yaml (trusted config)"] --> CORE
```

| # | Boundary | Untrusted input | Controls |
|---|---|---|---|
| 1 | Client → API | Uploaded files, ZIP archives, form fields, query strings, headers | Streaming 5 MB body limit (declared and chunked), file count and extension allow-list, ZIP checks (traversal, absolute paths, drive letters, symlinks, encryption, nesting, ratio and expanded size), Pydantic validation, generic 500 errors, optional constant-time API key, narrow CORS, security headers |
| 2 | File → parser | IaC file content | Safe YAML loader with an alias cap and only CloudFormation intrinsic tags, HCL2 parser, size cap before read, binary and encoding checks, error messages without file content |
| 3 | Parser → everything else | Secret-like values in IaC | Redacted at the parser boundary; findings, logs, API responses, SARIF, CLI output and the database hold metadata only (rule, location, resource) |
| 4 | Dashboard → API | Text returned by the API | Markdown-escaped before rendering; the dashboard has no database or parser access |
| 5 | Operator → configuration | `rules/*.yaml`, environment | **Trusted.** Rules are validated strictly, but whoever can edit them controls what is reported. Protect them like code |
| 6 | API → database | Stored scan data | Parameterised SQLAlchemy queries; database errors are translated without SQL text |

## Safe use

- **Keep it local.** Run the API and dashboard on `127.0.0.1` (the default, and how Docker
  Compose publishes ports). Do not expose them on a network without a reverse proxy that adds
  TLS, real authentication and rate limiting.
- **Set an API key** whenever more than one person or process can reach the API:
  `AUDITOR_API_KEY` must be 16+ random characters
  (`python -c "import secrets; print(secrets.token_urlsafe(32))"`). Pass it through the
  environment or a secret store, never in code, a committed `.env`, or a URL.
- **Treat findings as recommendations.** Review each suggested fix in context, apply it through
  your normal change process, and re-scan. The tool does not know your environment.
- **Do not treat a clean scan or a low score as proof of security.** A score of 0 means no
  baseline rule matched. Combine this tool with code review, plan-time and runtime controls.
- **Keep secrets out of IaC anyway.** Secret detection is pattern-based and redacts what it
  finds, but it can miss secrets, and the original file still contains them. Rotate any secret
  that was ever committed.
- **Protect the database.** It stores scan metadata (file names, resource addresses, rule IDs,
  line numbers), which describes your infrastructure. Restrict file or database access, and
  delete old data when it is no longer needed (`docker compose down -v` removes the demo volume).
- **Pin and audit dependencies.** Run `.\tasks.ps1 security` (bandit and pip-audit) before
  releases; CI runs both.
- **Use the containers as shipped:** non-root user, read-only root filesystem, dropped
  capabilities, `no-new-privileges`, health checks.

## Limitations

- **Not production-certified.** No penetration test, formal threat model sign-off or compliance
  audit has been performed.
- **Authentication is minimal.** A single optional shared API key; there is no user identity,
  RBAC, multi-tenancy, audit log or rate limiting. These are future hardening items.
- **Static analysis only.** Module calls, variables resolved at plan time, `count`/`for_each`
  expansion, remote state and CloudFormation macros or nested stacks are not evaluated, so
  findings can be missed or (less often) reported where a later value would fix them.
- **AWS baseline only.** Twelve rules cover common high-impact AWS misconfigurations. The model
  is multi-cloud ready, but Azure and GCP rules are not shipped.
- **Pattern-based secret detection** has false negatives and false positives.
- **The risk score is a prioritisation indicator,** not a compliance percentage or a breach
  probability.
- **Demo defaults.** SQLite, no API key and `http://` are for local demos only.

More detail: [LIMITATIONS.md](LIMITATIONS.md) and [ARCHITECTURE.md](ARCHITECTURE.md).

## Reporting a vulnerability

Please report suspected vulnerabilities privately to the repository owner (for example
through GitHub's private vulnerability reporting, if enabled) rather than in a public issue.
Include the version, steps to reproduce, and impact. Do not include real secrets or
production infrastructure code in the report.
