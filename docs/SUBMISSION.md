# Final submission

**Enterprise Security Guardrail Auditor**: a Python, API-first, offline scanner for Terraform
and CloudFormation (YAML and JSON). It checks files against a YAML security baseline, stores
scans in a free database (SQLite, or PostgreSQL through `DATABASE_URL`) and shows the results in
a Streamlit dashboard that calls the REST API.

Prepared on 13 December 2026 (prompt 15). Built with **Claude Code (Anthropic)** from start to
finish. The prompts are in [prompts.md](../prompts.md).

## Where everything is

| Item | Location |
|---|---|
| Public GitHub repository | https://github.com/amman2302/andela-enterprise-security-guardrail-auditor (MIT licence) |
| Tagle Tag summary | `docs/Tagle_Tag_summary/Your Personal Growth Profile - Tagle.ai.pdf` (see the note below) |
| Architecture deck | [docs/ARCHITECTURE.pptx](ARCHITECTURE.pptx), with [ARCHITECTURE.md](ARCHITECTURE.md), [ADR/](ADR/) and [diagrams/](diagrams/) (5 Draw.io files) |
| Final presentation | [docs/FINAL_PRESENTATION.pptx](FINAL_PRESENTATION.pptx), with the editable [FINAL_PRESENTATION.md](FINAL_PRESENTATION.md) and the 7-minute [DEMO_SCRIPT.md](DEMO_SCRIPT.md) |
| Requirements traceability | [docs/REQUIREMENTS_TRACEABILITY.md](REQUIREMENTS_TRACEABILITY.md) |
| Prompt log | [prompts.md](../prompts.md) (repository root) |
| Demo evidence | [evidence/demo-run-2026-12-12.txt](evidence/demo-run-2026-12-12.txt), [screenshots/](screenshots/) |
| Security and limitations | [SECURITY.md](SECURITY.md), [SECURITY_REVIEW.md](SECURITY_REVIEW.md), [LIMITATIONS.md](LIMITATIONS.md) |

### Tagle Tag summary

The Tagle.ai "Personal Growth Profile" was exported on 13 December 2026 from an assessment
completed on 10 December 2026. Headline result: stage **AI Operator** ("AI Ready" readiness),
pattern **The Architect** with a Catalyst edge.

The PDF holds the developer's name and personal assessment results. It is kept in the local
working copy and is committed to the public repository only if the developer confirms that it
should be published there.

## Elapsed time

The timer started at **16:36 UTC on 12 December 2026** (10:06 PM IST), with prompt 1.

| Measure | Time | Basis |
|---|---|---|
| Build, review, presentation and publication (prompts 1–14) | **2 h 48 m** | Last reply of prompt 14 at 19:24 UTC, 12 Dec |
| Idle gap before the final submission | about 22 h 11 m | 19:24 UTC, 12 Dec → 17:35 UTC, 13 Dec |
| Final submission preparation (prompts 15–17) | about 22 m | 17:35 → 17:57 UTC, 13 Dec |
| Total wall-clock time | **25 h 21 m** | 16:36 UTC, 12 Dec → 17:57 UTC, 13 Dec |

Active build time was well inside the 4–6 hour MVP target. Wall-clock time from the first prompt
to the final submission is over the 16-hour maximum window because of the idle gap, and is
reported as it is. Elapsed times per prompt are recorded in [prompts.md](../prompts.md).

## Tests and quality gates

Re-run on 13 December 2026 for the final submission, on Windows 11 with Python 3.13:

| Check | Command | Result |
|---|---|---|
| Tests and coverage | `pytest --cov` | **489 passed**, **92.36 %** branch coverage (gate: 80 %) |
| Formatting | `ruff format --check .` | 157 files already formatted |
| Lint | `ruff check .` | All checks passed |
| Types | `mypy` (strict) | No issues in 85 source files |
| Architecture | `lint-imports` | 3 contracts kept, 0 broken |
| Security lint | `bandit -c pyproject.toml -r auditor dashboard` | No issues |
| Reproducibility | Fresh clone from GitHub, new venv, `pip install -e ".[dev,dashboard]"`, `pytest --cov` | 489 passed, 92.36 % on a clean clone of commit 34c8110 |
| CI on GitHub | `.github/workflows/guardrail.yml` | Run 49015689245 on commit 34c8110: success |

Demo results (from the [evidence file](evidence/demo-run-2026-12-12.txt)):

- Insecure samples (Terraform, CloudFormation YAML, CloudFormation JSON): 12 findings (2
  critical, 7 high, 3 medium), risk score 87, grade F, gate failed.
- Secure samples: 0 findings, risk score 0, grade A, gate passed.
- `guardrail scan` exits 1 on the insecure sample and 0 on the secure sample.

## Cloud resources and accounts

- **No cloud resources were created.** The product is offline static analysis of IaC files. It
  has no cloud SDK dependency (`boto3`, Azure and Google SDKs are forbidden in the core by an
  import-linter contract), and nothing it does deploys or calls a cloud API.
- **No cloud commands were run.** The AWS, Azure and Google Cloud CLIs are installed on the
  development PC from earlier work, but a search of the full session record found no `aws`,
  `az`, `gcloud`, `terraform` or `pulumi` command run for this project. No containers were
  started either: Docker Desktop did not start on this PC.
- **No accounts were created for this project.** The only external service used was GitHub,
  for the public repository and CI.
- **Nothing needs decommissioning.** Account closure does not apply, and no account has been
  closed or verified as closed.

## Limitations

- **Static analysis only.** The tool reads IaC files. It does not inspect live cloud accounts,
  does not resolve values that depend on variables, modules or other stacks, and does not
  monitor continuously.
- **AWS rules only.** 12 rules (10 registered checks) cover S3, security groups, RDS, EBS, IAM,
  CloudTrail and hardcoded secrets. Azure and GCP are extension points, not implemented.
- **Secret detection is heuristic.** Conservative patterns can miss secrets under neutral keys
  and can flag realistic test values. Secret values are never stored or shown.
- **Risk score is a prioritisation indicator,** not a compliance percentage or proof of
  security.
- **No production authentication.** There is an optional API key; RBAC and tenant isolation are
  future work. Nothing here is certified for production use.
- **Not verified** (see the traceability matrix): Docker Compose run (Docker Desktop did not
  start), dashboard file-picker upload in the final review, the live presentation, and the "no
  manual edits" process claim beyond the recorded history.

Details: [LIMITATIONS.md](LIMITATIONS.md) and [SECURITY.md](SECURITY.md).
