# Final presentation: Enterprise Security Guardrail Auditor

This is the editable source for [FINAL_PRESENTATION.pptx](FINAL_PRESENTATION.pptx): the text of
all 12 slides, followed by the talk track. It runs 7 minutes in total; the timed walkthrough
with live commands is in [DEMO_SCRIPT.md](DEMO_SCRIPT.md).

To change the deck, edit this file, apply the same change in
`scripts/docs/build_final_deck.py`, which holds the layout, and rebuild:

```powershell
.venv\Scripts\python scripts\docs\build_final_deck.py
```

**Where the numbers come from.** Every number on the slides was measured on 12 December 2026:

- [evidence/demo-run-2026-12-12.txt](evidence/demo-run-2026-12-12.txt): scans, CLI exit codes
  and the check run.
- [quality-run-2026-12-12.txt](quality-run-2026-12-12.txt): coverage by module.
- [../prompts.md](../prompts.md): the prompts.
- The elapsed time reported at the end of each prompt.

All screenshots are real captures in [screenshots/](screenshots/).

---

## 1. Title and challenge context (0:00, 20 s)

**Graduate Vibe Coding Challenge: Enterprise Security Guardrail Auditor**

Finds risky Terraform and CloudFormation before it is deployed. It runs offline, explains every
finding and plugs into CI.

| Brief | Rules | Clock |
|---|---|---|
| Python, API-first, free database, dashboard | No manual code edits; every prompt in `prompts.md` | MVP target 4-6 h (16 h max); elapsed time reported every turn |

MVP v0.1.0 · 12 December 2026 · Built with Claude Code (Anthropic)

> **Say:** The challenge was to build a Python, API-first security tool with a free database and
> a dashboard, only by prompting one AI tool. This tool catches cloud misconfigurations in
> infrastructure code before anything is deployed.

## 2. Problem: one line of IaC can expose a whole environment (0:20, 30 s)

```hcl
# samples/terraform/insecure.tf
resource "aws_security_group" "insecure_sg" {
  ingress {
    description = "SSH from anywhere"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
```

Flagged as **AWS-EC2-001 (HIGH)** at line 25: SSH open to the internet.

Why it matters:

- **Mistakes travel.** Modules and templates are copied, so one bad default spreads.
- **Late is expensive.** After deployment, a misconfiguration is already exposed.
- **Reviews miss it.** Reviewers read logic; port ranges and ACLs blend in.
- **Proof for audit.** Teams need a repeatable, explainable record of each check.

> **Say:** With infrastructure as code, a security mistake is a text change that is copied and
> deployed automatically. This snippet is from our insecure sample. We want it caught in review,
> before anything exists.

## 3. Solution overview and MVP boundary (0:50, 30 s)

The pipeline runs Upload → Parse → Normalise → Evaluate → Score → Store → Report:

- **Input:** `.tf`, `.yaml`, `.yml`, `.json` or `.zip` files.
- **Processing:** files become resources, the 12 rules turn them into findings, and the
  findings give a score, a grade and a gate result.
- **Output:** results are stored in SQLite and served through the API, the dashboard, the CLI,
  JSON and SARIF.

| In the MVP (verified) | Out of scope (future) |
|---|---|
| Terraform, CloudFormation YAML and JSON parsing | Live cloud inventory or continuous monitoring |
| 12 AWS baseline rules as YAML policy-as-code | Azure and GCP rule packs |
| REST API with OpenAPI docs; Streamlit dashboard | Terraform plan or module resolution |
| `guardrail` CLI with CI exit codes and SARIF 2.1.0 | Applying fixes automatically (never planned) |
| SQLite history and trends (PostgreSQL by URL) | SSO, RBAC and multi-tenancy |

> **Say:** This is static analysis of files. It never connects to a cloud account, never runs
> Terraform and never changes the files it scans.

## 4. Hexagonal architecture and component diagram (1:20, 35 s)

- **Driving adapters:**
  - The Streamlit dashboard, which calls the API over HTTP.
  - The REST API (FastAPI, `/api/v1`).
  - The `guardrail` CLI (Typer), which scans locally or pushes to the API.
- **Application:** the scan, query and report use cases, plus the policy engine and check
  registry.
- **Domain:** Resource, Rule, Finding, Scan and RiskAssessment, using the standard library only.
- **Ports:** ParserPort, PolicyRepository, ScanRepository, FindingsRepository, RiskScorer and
  ReportExporter.
- **Driven adapters:**
  - Parsers: python-hcl2, safe YAML and JSON.
  - Policy and checks: `rules/baseline.yaml`.
  - Risk scorer: `rules/scoring.yaml`.
  - Persistence: SQLAlchemy 2 with SQLite.
  - Reporting: SARIF, JSON, CSV and Markdown.

Enforced on every run: `lint-imports` reports "Contracts: 3 kept, 0 broken".

Editable diagrams: [diagrams/02-hexagonal-architecture.drawio](diagrams/02-hexagonal-architecture.drawio)
and [diagrams/01-solution-architecture.drawio](diagrams/01-solution-architecture.drawio).

> **Say:** The domain imports nothing but the standard library. Three import-linter contracts
> and an architecture test fail the build if the dependency direction breaks. The dashboard sits
> outside the boundary and talks to the API over HTTP.

## 5. Multi-cloud extension strategy (1:55, 30 s)

| Cloud | Status | What exists |
|---|---|---|
| AWS | **Implemented** | Terraform and CloudFormation (YAML, JSON). 12 rules covering S3, security groups, RDS, EBS, IAM, CloudTrail and secrets. Verified by the demo and 489 tests. |
| Azure | **Extension point** | `azurerm_` and `azuread_` resources are parsed and tagged `azure`. There are no rules yet, so 0 findings means "not checked". |
| GCP | **Extension point** | `google_` resources are parsed and tagged `gcp`. There are no rules yet, so 0 findings means "not checked". |

Adding a cloud touches only data and adapters:

1. Map native types in `domain/resource_types.py`.
2. Register checks in `adapters/checks/`.
3. Add rules under `rules/<cloud>/`.
4. The domain and use cases stay unchanged.

Future scope: live inventory and continuous monitoring through cloud SDK adapters.

> **Say:** Only AWS has rules. Azure and GCP resources are recognised and tagged, which proves
> the extension point, but they are not evaluated yet. There is no live cloud connection for any
> provider.

## 6. Parser normalisation and policy-as-code (2:25, 30 s)

Terraform `aws_db_instance` and CloudFormation `AWS::RDS::DBInstance` both become one
`aws_rds_instance` resource.

- Each resource has a stable id, provider, type, name, attributes, file and line (null when
  unknown).
- CloudFormation is loaded with SafeLoader, which handles 20 intrinsic tags and rejects unknown
  tags.
- Hard-coded secrets are redacted while parsing, so checks only see metadata.
- Deploy-time values (`var.x`, `!Ref`) become "unknown"; they are never guessed.

```yaml
# rules/baseline.yaml
- id: AWS-EC2-001
  title: Security group must not allow SSH (22) from the internet
  severity: HIGH
  provider: aws
  resource_type: aws_security_group
  check:
    name: sg_public_ingress
    parameters:
      ports: [22]
      public_cidrs: ["0.0.0.0/0", "::/0"]
  rationale: Internet-exposed SSH is ...
  remediation: Restrict SSH to known ...
```

10 registered checks run the 12 rules; SSH, RDP and all-ports share `sg_public_ingress`.

## 7. Rule catalog and risk scoring formula (2:55, 30 s)

| Rule | Severity | What it flags |
|---|---|---|
| AWS-S3-001 | HIGH | Public bucket ACL or policy |
| AWS-S3-002 | MEDIUM | No default encryption |
| AWS-S3-003 | MEDIUM | Versioning disabled |
| AWS-EC2-001 | HIGH | SSH (22) from the internet |
| AWS-EC2-002 | HIGH | RDP (3389) from the internet |
| AWS-EC2-003 | CRITICAL | All ports from the internet |
| AWS-RDS-001 | HIGH | Publicly accessible RDS |
| AWS-RDS-002 | HIGH | Unencrypted RDS storage |
| AWS-EBS-001 | MEDIUM | Unencrypted EBS volume |
| AWS-IAM-001 | CRITICAL | Action `*` on Resource `*` |
| AWS-CT-001 | HIGH | CloudTrail missing or off |
| GEN-SEC-001 | HIGH | Hard-coded credential |

**Score** = `round(100 × (1 − e^(−W/40)))`, where W is the sum of the finding weights:
CRITICAL 10, HIGH 7, MEDIUM 4, LOW 1, INFO 0.

**Grades:** A 0–10, B 11–30, C 31–50, D 51–70, F 71–100.

- The gate fails if the score is above 50 or there is any CRITICAL finding. Both conditions are
  configurable.
- Insecure sample: W = 81, score 87, grade F.
- Secure sample: W = 0, score 0, grade A.
- All settings live in `rules/scoring.yaml` and were calibrated on the samples.

> **Say:** The score ranks work. It is not a compliance percentage or proof of security.

## 8. API and dashboard screenshots (backup slide)

These are real captures from the demo run.

| Screenshot | Shows |
|---|---|
| [07-openapi.png](screenshots/07-openapi.png) | Swagger UI at `/docs` |
| [02-risk-overview.png](screenshots/02-risk-overview.png) | Risk Overview: score 87, grade F, gate failed |
| [03-findings.png](screenshots/03-findings.png) | Findings with severity, rule and file filters |
| [04-analysis.png](screenshots/04-analysis.png) | Analysis by severity, rule and file |

The 7-minute talk shows these screens live. Use this slide only if the live demo fails.

## 9. Demo story: from 87 / F to 0 / A (3:25, 110 s, live)

| Step | Result |
|---|---|
| Upload `samples/terraform/insecure.tf` | 12 findings (2 critical, 7 high, 3 medium), 6 resources, score **87**, grade **F**, gate **failed** |
| Read the AWS-S3-001 guidance | Remove public ACLs, restrict bucket policy principals and enable S3 Block Public Access. Suggested fix, **not applied**: `aws_s3_bucket_public_access_block` with all four settings set to true |
| Upload `samples/terraform/secure.tf` | 0 findings, 11 resources, score **0**, grade **A**, gate **passed** |
| `cloudformation/insecure.yaml` and `cloudformation-json/insecure.json` | 12 findings, 87, F, fail |
| `cloudformation/secure.yaml` and `cloudformation-json/secure.json` | 0 findings, 0, A, pass |
| `guardrail scan samples/terraform/insecure.tf` / `secure.tf` | exit code 1 / 0 |

## 10. Testing, coverage, quality gates and known limitations (5:15, 30 s)

**489** tests passed · **92.36%** branch coverage · **3 / 3** import contracts kept · **0**
bandit issues.

Coverage by area, from the prompt 10 quality run (CI fails below 80%):

| Area | Coverage |
|---|---|
| Domain | 93.1% |
| Use cases | 94.4% |
| Parsers | 91.0% |
| Checks | 86.1% |
| Scoring | 96.2% |
| Repositories | 97.2% |
| API | 96.0% |
| CLI | 93.6% |
| Dashboard | 87.9% |

**Gates in CI and pre-commit:**

- ruff format and lint, and mypy --strict
- import-linter and the architecture tests
- bandit, pip-audit and detect-secrets
- pytest with coverage of at least 80%
- the `guardrail` gate on the secure samples

**Known limitations:**

- Static analysis only: no plan values, modules or live state.
- AWS rules only, and secret detection is pattern-based.
- One optional API key; no RBAC.
- The score ranks risk; it does not measure compliance.

## 11. Vibe-coding workflow (5:45, 40 s)

- **Tool:** Claude Code (Anthropic), in one session on the developer's PC, driven through Remote
  Control from a Claude project.
- **Prompts:** 13, verbatim and timestamped in `prompts.md`. Prompt 13 produced this deck.
- **Clock:** MVP built by 1 h 51 m (prompt 10); packaged at 2 h 08 m; audited at 2 h 21 m.

Elapsed minutes reported when each prompt finished:

| P1 | P2 | P3 | P4 | P5 | P6 | P7 | P8 | P9 | P10 | P11 | P12 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 3 | 17 | 34 | 50 | 58 | 67 | 78 | 90 | 99 | 111 | 128 | 141 |

Fixes the agent found and made itself:

- Chunked uploads skipped the 5 MB check; the size is now counted while streaming (P10).
- The API key could appear in a config printout; it is now hidden (P10).
- A safety check used `assert`, which `python -O` strips; it is now a real error (P10).
- The dashboard crashed on its first upload; the agent caught this in its own browser check
  (P8).
- A tool log holding environment tokens landed in the repo; it was deleted and logs are now
  ignored (P11).
- There was no CloudFormation JSON sample to demo; one was added with a parity test (P12).

> **Say, honestly:** The folder has no git history, so "no manual edits" is a process record, not
> a proof. Every change on record was made by the agent.

## 12. Roadmap and conclusion (6:25, 25 s)

**A working, tested assessment MVP, not a certified product.**

| Proven today | Next | Release status |
|---|---|---|
| Terraform, CloudFormation YAML and JSON scanned | Azure and GCP rule packs | Done: public GitHub repo under MIT, CI green ([amman2302/andela-enterprise-security-guardrail-auditor](https://github.com/amman2302/andela-enterprise-security-guardrail-auditor)) |
| Public S3 and public SSH flagged | Terraform plan JSON input; waivers with expiry | |
| 87 / F to 0 / A; CLI gate exits 1 / 0 | SSO, RBAC and audit log; PostgreSQL migrations | Open: run Docker Compose once Docker Desktop starts |
| API, dashboard, SARIF; 489 tests, 92% | PR comments and Code Scanning by default | |

Thank you. Questions? Evidence: [REQUIREMENTS_TRACEABILITY.md](REQUIREMENTS_TRACEABILITY.md).
