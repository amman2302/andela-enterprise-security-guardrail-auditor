# Enterprise Security Guardrail Auditor

Offline, API-first security auditor for **Terraform** (`.tf`) and **CloudFormation**
(`.yaml`, `.yml`, `.json`). It finds risky infrastructure-as-code before it is deployed,
explains each finding with remediation guidance, scores overall risk transparently, keeps scan
history, and gates CI pipelines.

> **Status: assessment MVP (v0.1.0).** It is tested (489 tests, 92% branch coverage) but makes
> no production-certification claim. Read [docs/SECURITY.md](docs/SECURITY.md) and
> [docs/LIMITATIONS.md](docs/LIMITATIONS.md) before relying on it.

## Contents

[Problem](#problem) ·
[Features](#features) ·
[Architecture](#architecture) ·
[Prerequisites](#prerequisites) ·
[Local quick start](#local-quick-start) ·
[Docker quick start](#docker-quick-start) ·
[API examples](#api-examples) ·
[CLI and CI](#cli-and-ci) ·
[Rule catalog](#rule-catalog) ·
[Risk score](#risk-score) ·
[Adding a rule](#adding-a-rule) ·
[Tests and quality](#tests-and-quality) ·
[Screenshots](#screenshots) ·
[How it was built](#how-it-was-built-vibe-coding-process) ·
[Documentation](#documentation)

## Problem

Misconfigured cloud infrastructure, such as public buckets, open SSH, unencrypted databases,
wildcard IAM and hard-coded secrets, is a leading cause of cloud breaches. These mistakes are
cheapest to fix in code review, before `terraform apply`. Teams need a scanner that:

- runs **offline**, with no cloud credentials and no code leaving the machine;
- explains **why** something is risky and **how** to fix it, without changing files itself;
- gives one **prioritisation score** and a **pass/fail gate** for CI;
- is **extensible**: new rules as data, new clouds and formats as adapters.

## Features

- **Parsers:** Terraform HCL2 and CloudFormation YAML/JSON (including `!Ref`, `!Sub` and other
  short-form intrinsics), with a safe YAML loader, size limits and secret redaction at the parser
  boundary. Everything is normalised into one cloud-agnostic resource model.
- **Policy as code:** 12 baseline rules in [rules/baseline.yaml](rules/baseline.yaml), covering
  S3, security groups, RDS, EBS, IAM, CloudTrail and hard-coded secrets, mapped to AWS FSBP, CIS
  and NIST controls. They are backed by 10 registered checks and validated strictly at load time.
- **Findings:** severity, file and line, resource, rationale, remediation and a suggested fix
  snippet. The fix is never applied.
- **Risk score:** a configurable, explainable 0–100 score, an A–F grade and a CI gate.
- **REST API:** FastAPI at `/api/v1`, OpenAPI docs, safe uploads (5 MB, ZIP traversal and
  symlink protection), optional API key, SARIF export.
- **Dashboard:** Streamlit and Plotly, with upload, risk gauge, findings filters, analysis
  charts and a trend view. It talks to the API only.
- **CLI:** `guardrail scan` (table, JSON or SARIF 2.1.0, with exit codes for CI) and
  `guardrail push` (sends files to the API).
- **History:** SQLAlchemy 2 with SQLite by default; PostgreSQL works through `DATABASE_URL`.
- **CI:** a GitHub Actions workflow with tests, lint, type checks, bandit, pip-audit, a security
  gate on the samples, and an optional Code Scanning upload.

## Architecture

Hexagonal (ports and adapters). The domain and use cases have no framework imports, and the
dependency direction is enforced by import-linter contracts and an architecture test.

```mermaid
flowchart LR
    subgraph Driving["Driving adapters"]
        API["FastAPI REST API<br/>/api/v1"]
        CLI["guardrail CLI<br/>(Typer + Rich)"]
    end
    DASH["Streamlit dashboard"] -- "HTTP only" --> API
    CLI -. "push: HTTP" .-> API
    subgraph Core["Core (framework-free)"]
        APP["Use cases<br/>scan · query · report · policy"]
        DOM["Domain<br/>Resource · Finding · Scan · RiskAssessment"]
        APP --> DOM
    end
    API --> APP
    CLI -- "scan: local" --> APP
    subgraph Driven["Driven adapters (behind ports)"]
        PARSE["Parsers<br/>Terraform · CloudFormation"]
        CHECKS["Checks + YAML policy"]
        SCORE["Risk scorer<br/>rules/scoring.yaml"]
        REPO["SQLAlchemy repositories<br/>SQLite / PostgreSQL"]
        SARIF["SARIF exporter"]
    end
    APP --> PARSE & CHECKS & SCORE & REPO & SARIF
```

More detail: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) (context, component, data-flow and
deployment diagrams, trust boundaries), the [ADRs](docs/ADR/README.md), editable
[Draw.io diagrams](docs/diagrams/) and the [architecture deck](docs/ARCHITECTURE.pptx).

```
auditor/domain        entities, value objects, risk model, redaction (stdlib only)
auditor/ports         inbound use-case and outbound dependency interfaces
auditor/application   registries, policy engine, scan / query / report use cases
auditor/adapters      parsers, checks, policy loader, persistence, scoring, reporting
auditor/api           FastAPI driving adapter
auditor/cli           Typer + Rich driving adapter
auditor/bootstrap     settings and composition root (wires adapters to ports)
dashboard/            Streamlit + Plotly REST client
rules/                baseline.yaml (rules) and scoring.yaml (score config)
samples/              secure and insecure Terraform, CloudFormation YAML and JSON
tests/                unit, integration, architecture, per-rule fixtures
docs/                 all project documentation
```

## Prerequisites

- **Local:** Python 3.11 or newer (developed on 3.13; the Docker image uses 3.11), `pip`, and
  optionally `make`. Windows users can use `./tasks.ps1`, which has the same targets.
- **Docker:** Docker Desktop or Docker Engine with Compose v2.
- No cloud account, credentials or network access is needed to scan.

## Local quick start

Get the code:

```bash
git clone https://github.com/amman2302/andela-enterprise-security-guardrail-auditor.git
cd andela-enterprise-security-guardrail-auditor
```

Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
.\tasks.ps1 install    # pip install -e ".[dev,dashboard,docs]"
.\tasks.ps1 demo       # create the DB, seed 7 days of history, scan both samples, start API + dashboard
```

macOS / Linux (or Git Bash with `make`):

```bash
python3 -m venv .venv && . .venv/bin/activate
make install
make demo
```

Then open the dashboard at <http://127.0.0.1:8501> and the API docs at
<http://127.0.0.1:8000/docs>. `Ctrl+C` stops both. Run the pieces separately with the
`init-db`, `seed`, `run-api` and `run-dashboard` targets.

Configuration is read from environment variables or a local `.env` file (copy
[.env.example](.env.example); `.env` is git-ignored):

| Variable | Default | Purpose |
|---|---|---|
| `DATABASE_URL` | `sqlite:///./auditor.db` | SQLite, or `postgresql+psycopg://…` with the `postgres` extra |
| `AUDITOR_API_KEY` | unset (no auth) | 16+ characters; when set, the API requires the `X-API-Key` header |
| `AUDITOR_CORS_ORIGINS` | dashboard origins | comma-separated; wildcards are refused |
| `AUDITOR_MAX_UPLOAD_BYTES` | `5242880` | upload limit (5 MB) |
| `AUDITOR_API_BASE_URL` | `http://127.0.0.1:8000` | where the dashboard and `guardrail push` find the API |

## Docker quick start

```powershell
docker compose up --build -d --wait              # API on 127.0.0.1:8000, dashboard on 127.0.0.1:8501
docker compose exec api python scripts/seed.py   # optional demo history
docker compose ps                                # both services should be "healthy"
docker compose down                              # stop (add -v to delete the data volume)
```

The same steps are available as the `docker-up`, `docker-seed` and `docker-down` targets of
`make` and `./tasks.ps1`.

- **Images:** one `Dockerfile` with two targets (`api` and `dashboard`) on `python:3.11-slim`.
  Both run as a non-root user (uid 10001), contain no build tools, and have a `HEALTHCHECK`. The
  dashboard image contains only Streamlit, Plotly and httpx, not the auditor code.
- **Hardening:** containers run with a read-only root filesystem, all capabilities dropped and
  `no-new-privileges`. Ports are published on `127.0.0.1` only.
- **Storage:** SQLite lives on the named volume `auditor-data` (`/data/auditor.db`), so history
  survives restarts.
- **Optional PostgreSQL profile:** choose the password yourself; nothing is hard-coded.

  ```powershell
  $env:POSTGRES_PASSWORD = "<choose a password>"
  $env:AUDITOR_DATABASE_URL = "postgresql+psycopg://auditor:<same password>@postgres:5432/auditor"
  docker compose --profile postgres up --build -d --wait
  ```

## API examples

Interactive docs: <http://127.0.0.1:8000/docs>. All business endpoints are under `/api/v1`.
When `AUDITOR_API_KEY` is set, add `-H "X-API-Key: <your key>"` to each call.

```powershell
# Health (no auth)
curl.exe http://127.0.0.1:8000/health

# Scan one or more files, or a .zip (5 MB limit)
curl.exe -F "files=@samples/terraform/insecure.tf" -F "source_name=demo" http://127.0.0.1:8000/api/v1/scans

# List scans, then read one
curl.exe "http://127.0.0.1:8000/api/v1/scans?limit=5"
curl.exe http://127.0.0.1:8000/api/v1/scans/<scan_id>

# Filter findings
curl.exe "http://127.0.0.1:8000/api/v1/scans/<scan_id>/findings?min_severity=HIGH"
curl.exe "http://127.0.0.1:8000/api/v1/scans/<scan_id>/findings?rule_id=AWS-IAM-001"

# SARIF 2.1.0 report, active rules, and the risk trend
curl.exe -o report.sarif http://127.0.0.1:8000/api/v1/scans/<scan_id>/report.sarif
curl.exe http://127.0.0.1:8000/api/v1/rules
curl.exe "http://127.0.0.1:8000/api/v1/stats/trend?limit=30"
```

Errors always use one envelope, `{"error": {"code", "message", "details"}}`, with the right
status code (400, 401, 404, 413, 415, 422, 500). A 500 never includes internal details.

## CLI and CI

```powershell
guardrail scan samples\terraform\insecure.tf                # Rich table; exit 1 because the gate fails
guardrail scan samples\terraform\secure.tf --fail-on HIGH   # exit 0
guardrail scan samples --format sarif -o guardrail.sarif    # SARIF 2.1.0 (schema-validated in tests)
guardrail scan samples --format json --threshold 30
guardrail push samples\terraform --source-name my-app       # sends the files to the REST API
```

Exit codes: `0` gate passed, `1` gate failed, `2` invalid input, `3` scan or API error.
`--fail-on` (`CRITICAL` … `LOW`, `NONE`) and `--threshold N` override the gate in
`rules/scoring.yaml`.

The CI workflow, [.github/workflows/guardrail.yml](.github/workflows/guardrail.yml):

- runs lint, mypy, the architecture contracts, bandit, pip-audit and the tests with coverage;
- gates on the secure samples and checks that the insecure sample fails;
- keeps the SARIF report as an artifact.

Upload to GitHub Code Scanning is optional: set the repository variable
`ENABLE_CODE_SCANNING=true`.

## Rule catalog

| ID | Severity | Rule | Check |
|---|---|---|---|
| AWS-S3-001 | HIGH | S3 bucket must not be publicly accessible via ACL or bucket policy | `s3_public_access` |
| AWS-S3-002 | MEDIUM | S3 bucket must declare default server-side encryption | `s3_encryption` |
| AWS-S3-003 | MEDIUM | S3 bucket versioning must be enabled | `s3_versioning` |
| AWS-EC2-001 | HIGH | Security group must not allow SSH (22) from the internet | `sg_public_ingress` |
| AWS-EC2-002 | HIGH | Security group must not allow RDP (3389) from the internet | `sg_public_ingress` |
| AWS-EC2-003 | CRITICAL | Security group must not allow all ports from the internet | `sg_public_ingress` |
| AWS-RDS-001 | HIGH | RDS instance must not be publicly accessible | `rds_public_access` |
| AWS-RDS-002 | HIGH | RDS instance storage must be encrypted | `rds_storage_encryption` |
| AWS-EBS-001 | MEDIUM | EBS volume must be encrypted | `ebs_encryption` |
| AWS-IAM-001 | CRITICAL | IAM policy must not allow `*` actions on `*` resources | `iam_wildcard_action_resource` |
| AWS-CT-001 | HIGH | CloudTrail must be declared and logging | `cloudtrail_enabled` |
| GEN-SEC-001 | HIGH | IaC must not contain hard-coded credentials or secrets | `hardcoded_secrets` |

The full rationale, remediation, fix snippets and framework mappings are in
[rules/baseline.yaml](rules/baseline.yaml), and the schema is in
[docs/RULES.md](docs/RULES.md). The insecure samples (Terraform, CloudFormation YAML and
CloudFormation JSON) trip all 12 rules; the secure samples produce none.

## Risk score

```
weighted_sum = Σ severity_weight(finding)        CRITICAL 10 · HIGH 7 · MEDIUM 4 · LOW 1 · INFO 0
risk_score   = round(100 × (1 − e^(−weighted_sum / K)))      K = 40, result 0–100
grade        = A ≤ 10 · B ≤ 30 · C ≤ 50 · D ≤ 70 · F > 70
gate         = fails if risk_score > 50 or any CRITICAL finding
```

Everything above is configurable in [rules/scoring.yaml](rules/scoring.yaml). The curve
saturates: many findings approach 100 but never pass it, and one critical finding already
scores 22. `samples/terraform/insecure.tf` scores **87 (F, gate fails)**; `secure.tf` scores
**0 (A, gate passes)**.

**Limitations.** The score is a **prioritisation indicator**, not a compliance percentage, a
probability of breach or proof of security:

- It counts findings by severity only.
- It knows nothing about exploitability, data sensitivity, compensating controls or the runtime
  environment.
- A score of 0 means "no baseline rule matched", not "secure".

See [ADR-0007](docs/ADR/0007-risk-scoring.md) and [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

## Adding a rule

1. **Reuse an existing check (no code).** Add an entry to `rules/baseline.yaml`. For example, a
   rule for internet-exposed PostgreSQL reuses `sg_public_ingress`:

   ```yaml
   - id: AWS-EC2-004
     title: Security group must not allow PostgreSQL (5432) from the internet
     enabled: true
     severity: HIGH
     provider: aws
     resource_type: aws_security_group
     check:
       name: sg_public_ingress
       parameters:
         ports: [5432]
         public_cidrs: ["0.0.0.0/0", "::/0"]
     rationale: Databases exposed to the internet are brute-forced and exploited.
     remediation: Allow 5432 only from application security groups or private CIDRs.
     frameworks:
       - {framework: NIST SP 800-53 Rev. 5, control: SC-7}
     version: 1.0.0
   ```

2. **Add a new kind of check.** Implement `CheckPort` in `auditor/adapters/checks/`, declare its
   parameters, and register it in `auditor/bootstrap/container.py`. The domain does not change.
3. **Add fixtures** under `tests/fixtures/rules/<RULE-ID>/` (`violating.tf`, `compliant.tf`,
   and the `.yaml` equivalents). The per-rule tests pick them up automatically.
4. **Run `.\tasks.ps1 test`.** Validation fails with a clear message on unknown checks, bad
   parameters, duplicate IDs or unknown keys.

## Tests and quality

```powershell
.\tasks.ps1 test       # 489 tests: unit, integration (API, CLI, DB), architecture, per-rule fixtures
.\tasks.ps1 coverage   # branch coverage; fails under 80% (currently 92%)
.\tasks.ps1 lint       # ruff format + check, mypy --strict, import-linter contracts
.\tasks.ps1 security   # bandit + pip-audit
.\tasks.ps1 check      # all of the above
```

`make` has the same targets. Pre-commit hooks are in
[.pre-commit-config.yaml](.pre-commit-config.yaml) (run `git init` first). The latest results,
fixed issues and known exclusions are in [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md).

## Screenshots

Captured from the review demo on 12 December 2026 (seeded database, `insecure.tf` selected).
How to recapture them: [docs/screenshots/README.md](docs/screenshots/README.md).

| Risk Overview | Findings |
|---|---|
| ![Risk Overview: 87/100, grade F, gate failed](docs/screenshots/02-risk-overview.png) | ![Findings table](docs/screenshots/03-findings.png) |
| **Analysis** | **Trend** |
| ![Analysis charts](docs/screenshots/04-analysis.png) | ![Trend chart](docs/screenshots/05-trend.png) |
| **Upload & Scan** | **Swagger UI** |
| ![Upload and scan form](docs/screenshots/01-upload-scan.png) | ![OpenAPI docs](docs/screenshots/07-openapi.png) |

CLI output: [docs/screenshots/06-cli.txt](docs/screenshots/06-cli.txt).

## How it was built (vibe-coding process)

This MVP was built by one developer working with an AI coding agent (Claude), under three fixed
rules:

1. **No manual edits.** The developer wrote prompts only. The agent wrote, ran and fixed all code,
   tests and documentation.
2. **Audit log.** Every prompt is recorded word for word, with a timestamp, in
   [prompts.md](prompts.md).
3. **Time box.** The target was an MVP in 4–6 hours, with 16 hours at most. Elapsed time was
   reported after every step.

The work ran as a sequence of focused prompts, each ending with passing tests and an updated
log:

1. Architecture and ADRs, then a scaffold with enforced layering.
2. Domain model and parsers, the policy engine and rules, risk scoring, and persistence.
3. The REST API, the dashboard, and the CLI with CI.
4. A quality and security hardening pass, then packaging.

Every prompt set explicit security constraints: no secret values in output, safe YAML only, no
execution of fixes, and no production-certification claims. The agent checked each claim by
running the code, for example by uploading the samples through the real API and dashboard and by
validating SARIF output against the official schema. The real defects it found along the way are
recorded in the ADRs and in [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md).

## Documentation

All project documentation is under [docs/](docs/). Only this README and
[prompts.md](prompts.md) live at the root.

| Document | Contents |
|---|---|
| [docs/REQUIREMENTS_TRACEABILITY.md](docs/REQUIREMENTS_TRACEABILITY.md) | Every challenge requirement, how it was verified, and the result |
| [docs/SUBMISSION.md](docs/SUBMISSION.md) | Final submission summary: links, elapsed time, test results, cloud resources, limitations |
| [docs/FINAL_PRESENTATION.pptx](docs/FINAL_PRESENTATION.pptx) | Final reviewer presentation (12 slides); text and talk track in [FINAL_PRESENTATION.md](docs/FINAL_PRESENTATION.md) |
| [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md) | Timed 7-minute presentation and live demo script |
| [docs/evidence/](docs/evidence/) | Captured output of the full demo run |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Diagrams, scope, trust boundaries, trade-offs, extension guide |
| [docs/ADR/](docs/ADR/README.md) | Architecture decision records 0001–0008 |
| [docs/SECURITY.md](docs/SECURITY.md) | Threat boundaries, safe use, limitations, reporting |
| [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md) | Hardening pass: tools, results, fixes, exclusions |
| [docs/LIMITATIONS.md](docs/LIMITATIONS.md) | Limits of static analysis, scoring and secret detection |
| [docs/diagrams/](docs/diagrams/) and [docs/ARCHITECTURE.pptx](docs/ARCHITECTURE.pptx) | Editable diagrams and the architecture deck |
| [docs/RULES.md](docs/RULES.md) | Rule schema and registered checks |

## License

MIT; see [LICENSE](LICENSE). Third-party dependencies keep their own licences.
