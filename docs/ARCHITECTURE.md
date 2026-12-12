# IaC Security Auditor: Solution Architecture

| | |
|---|---|
| Status | v0.9: domain, parsers, policy engine, risk scorer and persistence implemented; API, CLI and UI pending |
| Date | 2026-12-12 |
| Scope | Offline static analysis of Terraform and CloudFormation |
| Related | [ADRs](ADR/), [Limitations](LIMITATIONS.md), [Draw.io diagrams](diagrams/), [Slide deck](ARCHITECTURE.pptx) |

> This is an assessment-grade MVP design. It applies recognised secure-design practices
> but makes **no claim of production certification** (SOC 2, ISO 27001, FedRAMP, etc.).

---

## 1. Problem and goals

Misconfigured infrastructure-as-code (public buckets, open SSH, unencrypted databases)
reaches production because checks happen late or not at all. Teams need a fast, offline,
explainable check that runs on a laptop, in CI and behind a shared API with history.

**Goals (MVP)**

1. Scan Terraform (`.tf`) and CloudFormation (`.yaml`, `.yml`, `.json`) **offline**, no cloud credentials.
2. Normalise resources into a cloud-agnostic model.
3. Evaluate them against a configurable **YAML policy-as-code** baseline.
4. Produce findings with remediation guidance and a **transparent Risk Score**.
5. Persist scans for audit history (SQLite default, PostgreSQL-ready).
6. Expose a versioned REST API (`/api/v1`), a CLI and a Streamlit dashboard.

**Non-goals (MVP)**: live cloud inventory, continuous monitoring, auto-remediation,
Terraform plan/state evaluation, multi-tenant RBAC (designed for, not built).

---

## 2. System context

```mermaid
flowchart LR
    dev([Engineer]) -->|guardrail scan / push| cli[CLI<br/>Typer + Rich]
    ci([CI pipeline]) -->|guardrail scan --fail-on HIGH| cli
    sec([Security reviewer]) -->|browser| dash[Streamlit dashboard]
    cli -->|HTTPS + API key<br/>push mode| api[Auditor REST API<br/>FastAPI /api/v1]
    dash -->|HTTPS + API key<br/>REST only| api
    api --> db[(SQLite / PostgreSQL)]
    api --> rules[[YAML rule baseline]]
    cli -.->|local mode, in-process| core[Auditor core]
    repo[(IaC repository<br/>.tf / .yaml / .json)] --> cli
    future[[Future: cloud inventory<br/>AWS / Azure / GCP APIs]] -. not in MVP .-> api
```

---

## 3. Components

```mermaid
flowchart TB
    subgraph Driving["Driving adapters"]
        API[api<br/>FastAPI routers, Pydantic schemas, auth]
        CLI[cli<br/>Typer commands, Rich output, httpx push client]
    end
    subgraph Core["Hexagon (framework-free)"]
        IN[ports.inbound<br/>RunScan, GetScan, ListScans,<br/>ListFindings, ListRules, ExportReport]
        APP[application<br/>PolicyEngine, CheckRegistry,<br/>ParserRegistry, use-case services]
        DOM[domain<br/>Resource, Scan, Rule/Policy,<br/>Finding, EvaluationResult, RiskAssessment]
        OUT[ports.outbound<br/>ParserPort, CheckPort,<br/>PolicyRepository, ScanRepository,<br/>FindingsRepository, RiskScorer,<br/>ReportExporter, Clock, IdGenerator]
    end
    subgraph Driven["Driven adapters"]
        PAR[parsers<br/>Terraform hcl2, CFN YAML/JSON,<br/>input validation]
        PER[persistence<br/>SQLAlchemy 2.x]
        POL[policy<br/>YAML policy repository]
        CHK[checks<br/>registered check adapters]
        SCO[scoring<br/>weighted severity,<br/>rules/scoring.yaml]
        REP[reporting<br/>json, csv, sarif, markdown]
    end
    BOOT[bootstrap<br/>settings + composition root]
    DASH[dashboard<br/>Streamlit + Plotly]

    API --> IN
    CLI --> IN
    IN --- APP
    APP --> DOM
    APP --> OUT
    PAR -.implements.-> OUT
    PER -.implements.-> OUT
    POL -.implements.-> OUT
    SCO -.implements.-> OUT
    REP -.implements.-> OUT
    BOOT --> API
    BOOT --> CLI
    BOOT --> PAR & PER & POL & SCO & REP
    DASH -->|HTTP /api/v1| API
```

| Package | Responsibility | May import |
|---|---|---|
| `auditor/domain` | Entities, value objects, rule evaluator | stdlib only |
| `auditor/ports` | Inbound use-case and outbound dependency interfaces (`typing.Protocol`) | domain |
| `auditor/application` | Use-case orchestration | domain, ports |
| `auditor/adapters/*` | One technology each: parsers, persistence, policy, scoring, reporting | domain, ports, own library |
| `auditor/api`, `auditor/cli` | Driving adapters | application, ports, domain, bootstrap |
| `auditor/bootstrap` | Settings and dependency wiring (composition root) | everything in `auditor` |
| `dashboard/` | Streamlit UI, separate deployable | REST API only, never `auditor` |

---

## 4. Hexagonal architecture

```mermaid
flowchart LR
    subgraph left["Driving side"]
        A1[FastAPI REST]
        A2[Typer CLI]
        A3[Future: GitHub App / webhook]
    end
    subgraph hex["Application hexagon"]
        direction TB
        P1{{Inbound ports}}
        UC[Use cases]
        D[Domain model<br/>+ PolicyEngine]
        P2{{Outbound ports}}
        P1 --> UC --> D
        UC --> P2
    end
    subgraph right["Driven side"]
        B1[ParserPort: TerraformParser, CloudFormationParser]
        B3[PolicyRepository: YamlPolicyRepository]
        B4[ScanRepository / FindingsRepository: SQLAlchemy]
        B5[RiskScorer: WeightedSeverityScorer]
        B6[ReportExporter: JSON, CSV, SARIF, Markdown]
    end
    A1 --> P1
    A2 --> P1
    A3 -.-> P1
    P2 --> B1 & B3 & B4 & B5 & B6
```

**Dependency rule.** Source dependencies point inwards only. Adapters depend on ports;
the core never imports an adapter or a framework. This is **enforced**, not just documented:

* `tests/architecture/test_dependency_direction.py` (stdlib `ast`, runs with `pytest`): layer
  direction, framework-free core, adapter independence, dashboard-is-REST-only, and that
  every module imports cleanly.
* `import-linter` contracts in `pyproject.toml` (`lint-imports`): layered, forbidden and
  independence contracts.

Validation on 2026-12-12 (after the parser milestone): all architecture tests pass, 3/3
import-linter contracts kept, `mypy --strict` clean.

---

## 5. Multi-cloud model

The evaluation core is cloud-agnostic. Provider specifics enter only as **data** on the
normalised `Resource` (implemented in `auditor/domain/resource.py`):

* `Resource = (resource_id, provider, resource_type, name, attributes, source_file,
  source_line?, source_format, native_type, tags)`. `resource_id` is a stable hash of format,
  file, type and name; `source_line` is `None` when it cannot be determined (never invented).
* **Normalised type convention** (`auditor/domain/resource_types.py`):
  `<provider>_<service>_<resource>` in lower_snake_case, following Terraform naming where it is
  unambiguous: `aws_s3_bucket`, `aws_security_group`, `aws_rds_instance`, `aws_ebs_volume`,
  `aws_iam_policy`, `aws_cloudtrail`, plus S3 split resources, `aws_iam_role`, `aws_kms_key`.
  Terraform aliases (`aws_db_instance` -> `aws_rds_instance`) and the CloudFormation map
  (`AWS::RDS::DBInstance` -> `aws_rds_instance`) are data in the domain; unmapped types get a
  deterministic fallback (`AWS::Lambda::Function` -> `aws_lambda_function`) but are not
  "supported" by baseline rules.
* The provider is derived from the type prefix (`aws_`, `azurerm_`, `google_`, `AWS::`).
* Rules target normalised types and may pin a `provider`.
* Expressions that need deployment-time input (`var.x`, `!Ref`, `!Sub`, `jsonencode(...)`)
  become `UnresolvedValue(expression, origin)` so rules report "unknown" instead of guessing.
* Secret values are redacted by a pure domain service before a `Resource` exists.

```mermaid
flowchart LR
    subgraph Parsers["ParserPort adapters (one per format)"]
        TF[Terraform HCL<br/>python-hcl2]
        CY[CloudFormation YAML<br/>CfnSafeLoader]
        CJ[CloudFormation JSON<br/>json]
        FUT1[Future: Bicep / ARM / K8s]
    end
    CONV[[Domain conventions<br/>resource_types.py<br/>+ redaction]]
    RES[(Resource<br/>provider + normalised resource_type<br/>e.g. aws_rds_instance)]
    ENG[PolicyEngine<br/>provider-agnostic]
    CHK[Registered checks<br/>adapters/checks]
    RULES[[rules/baseline.yaml]]
    TF & CY & CJ & FUT1 --> RES
    CONV -. used by .-> TF & CY & CJ
    RES --> ENG
    RULES --> ENG
    CHK --> ENG
    LIVE[[Future: live inventory adapters<br/>boto3 / azure-sdk / google-cloud]] -.-> RES
```

MVP ships the AWS conventions; Azure and GCP are extension points (type entries + rule folders).
Live cloud inventory would be **another adapter that produces `Resource` objects**, so rules and
scoring are reused unchanged.

### Adding a provider or parser without touching the domain core

**New cloud provider (e.g. Azure):**
1. Add `ResourceTypeSpec` entries (e.g. `azurerm_storage_account`) to
   `auditor/domain/resource_types.py`. This is convention data, not logic; the Terraform parser
   already derives `CloudProvider.AZURE` from the `azurerm_` prefix.
2. Add check adapters for the new resource types in `auditor/adapters/checks/` and register
   them in `build_check_registry`; add rules referencing them to the policy YAML.
3. For a brand-new provider, add one `CloudProvider` enum value and its type prefix.

**New IaC format (e.g. Azure Bicep, Kubernetes manifests):**
1. Add `auditor/adapters/parsers/bicep_parser.py` implementing `ParserPort`
   (`supports(path)`, `parse(path) -> list[Resource]`) and raising `ParseError`.
2. Add `IaCFormat.BICEP` (data-only enum value) and any native-type map it needs.
3. Register it in the `ParserRegistry` built by the composition root and allow its extension
   in input validation.

In both cases `Resource`, `PolicyEngine`, use cases, scoring, persistence, API and dashboard
are untouched. The architecture tests fail the build if a new adapter imports another adapter
or the core imports the new library.

### Policy engine (policy-as-code)

Rules are **data** (`rules/baseline.yaml`); checks are **code** registered behind `CheckPort`.

```mermaid
flowchart LR
    Y[[rules/baseline.yaml]] --> L[YamlPolicyRepository<br/>safe_load + strict schema]
    L --> P[(Policy / Rule)]
    REG[CheckRegistry<br/>built in composition root] --> E
    P --> E[PolicyEngine]
    RES[(Resource[])] --> E
    E -->|rule.applies_to: provider + resource_type| C[Check.run]
    C -->|FAIL| F[(Finding<br/>rule metadata + safe evidence)]
    C -->|UNKNOWN| U[(UnknownResult)]
    C -->|raises| X[(isolated error)]
```

1. `validate(policy)`: every enabled rule must name a registered check and pass its parameter
   validation; otherwise `PolicyValidationError` lists the rule ids. Disabled rules only warn.
2. For each enabled rule, targets are the resources matching its `provider` and `resource_type`
   (`*` allowed). SCAN-scoped checks (CloudTrail) also run with no targets to judge absence.
3. Check results become `Finding`s (deduplicated per rule and resource, sorted by severity) or
   `UnknownResult`s when a value is not statically known. The engine never applies fixes or
   writes files. See [LIMITATIONS.md](LIMITATIONS.md).

Starter baseline: 12 rules over 10 checks (S3 public access, encryption, versioning; SSH, RDP and
all-ports ingress; RDS public access and encryption; EBS encryption; IAM `*`/`*`; CloudTrail;
hard-coded secrets).

### Risk scoring

`WeightedSeverityScorer` implements the `RiskScorer` port; everything tunable is in
`rules/scoring.yaml` ([ADR-0007](ADR/0007-risk-scoring.md)).

```
weighted_sum = Σ weight(severity)          CRITICAL 10, HIGH 7, MEDIUM 4, LOW 1, INFO 0
risk_score   = round(100 × (1 − e^(−weighted_sum / K)))      K = 40, round half up, 0..100
grade        = A ≤ 10 < B ≤ 30 < C ≤ 50 < D ≤ 70 < F
gate         = FAIL if score > 50 or any finding ≥ CRITICAL   (both configurable / nullable)
```

The result carries score, grade, gate (pass/fail with reasons), weighted total, and breakdowns
of the weighted sum by severity, file and rule. Zero findings always give 0 / A; the score is
bounded, deterministic and monotonic.

| Calibration input | Weighted | Score | Grade | Gate |
|---|---|---|---|---|
| secure samples (Terraform, CloudFormation) | 0 | 0 | A | pass |
| `tests/fixtures/secure_template.json` (1 HIGH, 2 MEDIUM) | 15 | 31 | C | pass |
| insecure samples, each (2 CRITICAL, 7 HIGH, 3 MEDIUM) | 81 | 87 | F | fail |
| single CRITICAL / HIGH / MEDIUM / LOW finding | 10 / 7 / 4 / 1 | 22 / 16 / 10 / 2 | B / B / A / A | fail / pass / pass / pass |

> The risk score is a **prioritisation indicator**. It is not a compliance percentage, a
> probability of breach, or proof that infrastructure is secure: it only reflects the findings
> the baseline can detect statically (see [LIMITATIONS.md](LIMITATIONS.md)).

### Persistence

The use cases depend on `UnitOfWork`, `ScanRepository`, `FindingsRepository` and
`PolicySnapshotRepository` (ports); SQLAlchemy lives only in `adapters/persistence`
([ADR-0002](ADR/0002-database.md)).

```mermaid
erDiagram
    POLICY_SNAPSHOTS ||--o{ POLICY_RULES : contains
    POLICY_SNAPSHOTS ||--o{ SCANS : "evaluated with"
    SCANS ||--o{ FINDINGS : has
    POLICY_SNAPSHOTS {
        string digest PK "sha256 of the policy YAML"
        string name
        string version
        int rule_count
        datetime created_at
    }
    POLICY_RULES {
        string snapshot_digest PK,FK
        string rule_id PK
        int position
        string version
        bool enabled
        string severity
        string provider
        string resource_type
        string check_name
        json definition "parameters, rationale, remediation, frameworks, fix"
    }
    SCANS {
        string id PK
        datetime created_at
        string source_name
        string status
        int file_count
        int resource_count
        int finding_count
        int risk_score "0-100"
        string grade "A-F"
        string gate_status "pass or fail"
        string policy_digest FK "ON DELETE RESTRICT"
        json summary "severity counts, risk breakdowns, gate reasons, errors"
    }
    FINDINGS {
        string id PK
        string scan_id FK "ON DELETE CASCADE"
        string rule_id
        string severity
        int severity_rank
        string provider
        string resource_type
        string resource_name
        string file
        int line "nullable"
        text message
        text remediation
        json frameworks
        json evidence "safe metadata only"
    }
```

* `RunScan` persists the policy snapshot, scan and findings in **one transaction**; any failure
  rolls everything back and surfaces as `RepositoryError` (safe message).
* Queries: get scan (with or without findings), list scans (source, status, paging), list and
  count findings (scan, rules, severities, minimum severity, provider, resource type, file,
  paging; ordered by severity), trends (latest completed scans, oldest first) and policy
  snapshots.
* SQLite foreign keys are enabled on every connection. The schema is created only by
  `scripts/init_db.py` / the seed command (`init_schema`, idempotent, versioned in
  `schema_info`); the API will call `check_schema` at start-up.
* `scripts/seed.py` runs the real use case over `samples/` seven times across the last seven
  days (insecure → mixed → secure per application) so dashboards have trend data.

---

## REST API (v0.6)

`auditor/api` is a driving adapter. `create_app(services, config)` assembles HTTP concerns
only; `auditor/bootstrap/asgi.py` builds the use cases (composition root) and is the uvicorn
entry point: `uvicorn auditor.bootstrap.asgi:create_app --factory`.

```mermaid
sequenceDiagram
    participant C as Client (CLI push / dashboard / CI)
    participant A as FastAPI router
    participant U as UploadStager (temp dir)
    participant S as ScanService
    participant R as Unit of Work (SQLAlchemy)
    C->>A: POST /api/v1/scans (multipart, X-API-Key)
    A->>A: auth, Content-Length and form validation
    A->>U: stage(files)  - allow-list, UTF-8, safe ZIP
    U-->>A: private temp paths
    A->>S: execute(ScanCommand)
    S->>R: save snapshot, scan, findings (one transaction)
    S-->>A: Scan
    A->>U: remove temp dir (always)
    A-->>C: 201 ScanDetail + Location
```

| Endpoint | Use case |
|---|---|
| `POST /api/v1/scans` | `ScanService.execute` |
| `GET /api/v1/scans`, `/{id}`, `/{id}/findings` | `QueryService` |
| `GET /api/v1/scans/{id}/report.sarif` | `ReportService` + `SarifExporter` |
| `GET /api/v1/rules` | `PolicyService` |
| `GET /api/v1/stats/trend` | `QueryService.trends` |
| `GET /health` | database probe |

Errors use one envelope, `{"error": {"code", "message", "details"}}`. Upload limits, ZIP
rules, CORS and optional API-key auth are described in ADR-0005. Production authentication
and RBAC are future hardening (see `docs/LIMITATIONS.md`).

## CLI and CI gate (v0.8)

`guardrail` (Typer + Rich, `auditor/cli/main.py`) has two modes:

| Command | Path to the core | Output | Exit codes |
|---|---|---|---|
| `guardrail scan PATH [--format table\|json\|sarif] [--fail-on SEV\|NONE] [--threshold N] [-o FILE]` | In-process `ScanService` built by `bootstrap/cli_wiring.py` (offline, never persists) | Rich table (stdout), JSON `guardrail-scan/v1`, or SARIF 2.1.0 | 0 pass, 1 gate failed, 2 invalid input, 3 scan error |
| `guardrail push PATH [--api-url] [--enforce-gate] [--json]` | `POST /api/v1/scans` via `cli/api_client.py` only | Scan id, result and link | 0, 1 (with `--enforce-gate`), 2, 3 |

`--fail-on` and `--threshold` override the gate in `rules/scoring.yaml` for that run only.
Reported paths are relative to the current directory, so SARIF URIs match the repository
layout. SARIF is validated in tests against the official OASIS 2.1.0 JSON schema.

`.github/workflows/guardrail.yml` installs dependencies, runs lint, type checks, import
contracts and tests, then gates on the secure samples (`--fail-on HIGH --threshold 30`),
checks that the insecure sample is still rejected, and keeps the SARIF as an artifact.
Uploading to GitHub Code Scanning is an optional job, enabled with the repository variable
`ENABLE_CODE_SCANNING=true` once Code Scanning is available for the repository.

## 6. Data flow

```mermaid
sequenceDiagram
    autonumber
    actor U as User / CI
    participant C as CLI or Dashboard
    participant A as FastAPI /api/v1
    participant V as Input validation
    participant S as RunScan use case
    participant P as ParserPort
    participant R as PolicyRepository
    participant E as PolicyEngine + checks
    participant K as RiskScorer
    participant D as Scan/Findings repositories
    U->>C: scan files / upload zip
    C->>A: POST /api/v1/scans (multipart, X-API-Key)
    A->>V: size, type, count, zip traversal, UTF-8 checks
    V-->>A: validated paths in a private temp dir
    A->>S: ScanCommand
    loop each file (ParserRegistry picks the parser)
        S->>P: parse(path)
        P-->>S: Resource[] (normalised, secrets redacted) or ParseError
    end
    S->>R: load_policy()
    S->>E: evaluate(policy, resources)
    E-->>S: EvaluationResult (findings, unknowns, errors)
    S->>K: assess(findings, resources)
    K-->>S: RiskAssessment (score, grade, gate, breakdowns)
    S->>D: save(scan), add_many(findings)
    S-->>A: Scan
    A-->>C: 201 ScanResponse (id, score, counts)
    C->>A: GET /api/v1/scans/{id}/findings
```

In **local CLI mode** steps 2-3 happen in-process (`guardrail scan PATH`) with the same
validation and use case; persistence is optional (`--save`).

---

## 7. CLI and dashboard boundary

| Client | Mode | Path to the core | Why |
|---|---|---|---|
| CLI `guardrail scan` | Local, offline | In-process via `bootstrap` -> `RunScanUseCase` | Works without a server or network; ideal for laptops and CI gates (`--fail-on HIGH` exit codes). |
| CLI `guardrail push` | Remote | HTTP `POST /api/v1/scans` via `cli/api_client.py` | Results land in the shared, audited history visible to the team. |
| Dashboard | Remote only | HTTP `/api/v1/*` via `dashboard/api_client.py` | One enforcement point for auth, validation and audit; the UI can be deployed, scaled and secured separately and holds no DB credentials. |

The dashboard never imports `auditor` (enforced by a test). Its five sections (Upload & Scan,
Risk Overview, Findings, Analysis, Trend) read everything from the API; see ADR-0006. The CLI's local mode reuses the
exact same use case and validation as the API, so results are identical in both modes.

---

## 8. Deployment

```mermaid
flowchart TB
    subgraph Laptop["Developer laptop / CI runner"]
        CLI1[auditor CLI<br/>local scan]
    end
    subgraph MVP["MVP: single host (docker compose or two processes)"]
        API1[uvicorn: FastAPI app<br/>:8000]
        DASH1[streamlit: dashboard<br/>:8501]
        SQL[(SQLite file<br/>./auditor.db)]
        RULES1[[./rules mounted read-only]]
        DASH1 -->|HTTP| API1
        API1 --> SQL
        API1 --> RULES1
    end
    subgraph Future["Future: production-style"]
        LB[Reverse proxy / TLS<br/>OIDC SSO]
        API2[API replicas<br/>stateless]
        DASH2[Dashboard replicas]
        PG[(Managed PostgreSQL)]
        Q[[Job queue for large scans]]
        LB --> API2 & DASH2
        DASH2 --> API2
        API2 --> PG
        API2 --> Q
    end
    CLI1 -->|push| API1
```

The API is stateless (state lives in the database), so moving from SQLite to PostgreSQL is a
`DATABASE_URL` change (`postgresql+psycopg://...`); Alembic is introduced before the first schema change (ADR-0002).

---

## 9. MVP versus future scope

| Capability | MVP | Future |
|---|---|---|
| Inputs | `.tf`, CFN `.yaml/.yml/.json`, `.zip` bundles | Terraform plan JSON, Bicep/ARM, Kubernetes, Pulumi |
| Providers | AWS rules + type map; Azure/GCP extension points | Full Azure/GCP baselines, OCI |
| Policies | YAML rules, read-only API | Rule CRUD, exceptions/waivers with expiry, policy packs (CIS, NIST) |
| Scoring | Configurable weighted severity, grades and CI gate | Asset criticality, exploitability, trend baselines |
| Persistence | SQLite, explicit versioned schema init, unit of work | PostgreSQL, Alembic migrations, retention policies |
| Security | API key, validation, redaction, audit history | OIDC SSO, RBAC, tenant isolation (row-level), signed reports |
| Runtime | Synchronous scans | Async job queue, live cloud inventory, continuous monitoring, drift detection |
| Integrations | JSON/CSV/SARIF/Markdown export | GitHub/GitLab PR comments, Jira, Slack, SIEM |

---

## 10. Trust boundaries

```mermaid
flowchart LR
    subgraph TB0["Untrusted"]
        F[Uploaded IaC files and zips]
        N[Network clients]
    end
    subgraph TB1["Boundary 1: API edge"]
        AUTH[API key auth<br/>size/type/count limits]
        VAL[Input validation<br/>zip traversal + bomb guards]
    end
    subgraph TB2["Boundary 2: trusted core"]
        CORE[Use cases + domain]
        RULES[[Rule baseline<br/>admin-controlled]]
    end
    subgraph TB3["Boundary 3: data store"]
        DB[(Database<br/>redacted evidence only)]
    end
    N --> AUTH --> VAL --> CORE
    F --> VAL
    RULES --> CORE
    CORE --> DB
```

1. **Client to API**: every request is untrusted until authenticated and validated.
2. **Parsed content to core**: IaC content is treated as data. It is parsed, never executed;
   no `terraform init`, no provider plugins, no template evaluation.
3. **Core to storage**: only redacted evidence is persisted. DB credentials live only in the API process.
4. **Rule baseline**: rules are admin-controlled data loaded with `yaml.safe_load` and schema-validated.

---

## 11. Threat considerations

| Threat | Example | Mitigation (MVP) | Future |
|---|---|---|---|
| Malicious YAML | `!!python/object` gadget, billion laughs | `SafeLoader` subclass with only CFN intrinsic tags; bounded alias expansion; size caps | Fuzzing in CI |
| Zip slip / bombs | `../../etc/passwd`, 42.zip | In-memory extraction, path normalisation, reject absolute/`..`/symlinks/nested zips, ratio and total size caps | Sandboxed worker |
| Oversized input / DoS | 1 GB upload | Per-file and total size limits, max file count, request timeouts | Rate limiting, async queue |
| Secret leakage | Hard-coded passwords in `.tf` | Redaction in parsers (domain redaction service); evidence stores path + masked value; no raw file contents persisted; logs exclude bodies | Secret-scanning rule pack |
| Injection | SQL via filters, path injection | SQLAlchemy parameter binding, Pydantic validation, allow-listed sort fields, sanitised paths | |
| Unauthorised access | Reading others' scans | API key on all `/api/v1` routes, constant-time compare, CORS restricted to dashboard | OIDC, RBAC, per-tenant row isolation |
| Tampering with history | Deleting embarrassing scans | No delete endpoint in MVP; append-only scan records with timestamps and policy version | Signed/hashed audit log |
| Rule tampering | Weakening the baseline | Rules on read-only mount; policy version hash stored per scan | Signed policy packs, approval workflow |
| Code injection via policy | Malicious rule file | Rules are data only (`safe_load`, strict schema); they can only name registered checks with validated parameters | Signed policy packs |
| Secret leakage via findings | Evidence echoes a detected credential | Parsers redact before a `Resource` exists; evidence is scalar, capped, rejects the redaction marker | Secret-scanner integration |

---

## 12. Technology choices and trade-offs

| Area | Choice | Trade-off | ADR |
|---|---|---|---|
| Architecture | Hexagonal, `typing.Protocol` ports | More files and mapping code; buys testability and swap-ability | [0001](ADR/0001-hexagonal-architecture.md) |
| Database | SQLAlchemy 2.x, SQLite default | SQLite single-writer limits; PostgreSQL via URL | [0002](ADR/0002-database.md) |
| Parsing | python-hcl2, custom safe CFN loader, `json` | No variable/module resolution (unknowns reported) | [0003](ADR/0003-parser-strategy.md) |
| Policies | YAML rules + registered Python checks | New check types need a code release; tuning is YAML only | [0004](ADR/0004-policy-engine.md) |
| API | FastAPI + Pydantic, `/api/v1`, API key | API key is coarse; OIDC later | [0005](ADR/0005-api-design.md) |
| Dashboard | Streamlit + Plotly over REST | Less UI control than a SPA; fastest to deliver | [0006](ADR/0006-dashboard.md) |
| Scoring | Weighted severity with saturation constant K (YAML-configured) | Ignores asset context; saturates near 100; fully explainable | [0007](ADR/0007-risk-scoring.md) |
| Multi-cloud | Normalised type conventions in the domain | Mapping table per provider; rules stay portable | [0008](ADR/0008-cloud-provider-abstraction.md) |
| CLI | Typer + Rich | | |
| Quality | pytest, ruff, mypy (strict), import-linter | | |

---

## 13. Repository layout

```
auditor/
  domain/            resource, scan, finding, risk, policy, resource_types, value objects,
                     evaluation, errors, services/redaction.py
  ports/             inbound.py, outbound/{parser,checks,repositories,scoring,reporting,system}.py
  application/       parser_registry.py, check_registry.py, policy_engine.py, scan_service.py, query_service.py, report_service.py
  adapters/
    parsers/         terraform_parser.py, cloudformation_parser.py, cfn_yaml_loader.py, _io.py, input_validation.py
    persistence/     database.py, models.py, mappers.py, sqlalchemy_repositories.py
    checks/          aws_s3, aws_network, aws_iam, aws_cloudtrail, attribute, secrets
    policy/          yaml_policy_repository.py
    reporting/       json/csv/sarif/markdown exporters
    scoring/         weighted_severity_scorer.py, yaml_scoring_config.py
    system.py        UtcClock, Uuid4Generator
  api/               app.py, schemas.py, dependencies.py, routers/
  cli/               main.py, api_client.py
  bootstrap/         settings.py, container.py, seed.py
dashboard/           app.py, api_client.py (REST client only)
rules/               baseline.yaml (policy-as-code baseline), scoring.yaml (risk score config)
samples/             terraform/, cloudformation/ secure and insecure examples
tests/               unit/, integration/, architecture/, fixtures/rules/<RULE-ID>/
docs/                ARCHITECTURE.md, LIMITATIONS.md, ADR/, diagrams/*.drawio, ARCHITECTURE.pptx
scripts/            init_db.py, seed.py, docs/ (diagram and deck generators)
prompts.md           challenge prompt log (repository root)
```
