# ADR-0005: Versioned REST API with FastAPI

Status: Accepted (implemented v0.6) · Date: 2026-12-12

## Context
The system is API-first: the dashboard and the CLI `push` command use the same API, which must
be self-documenting, validated, and safe to expose to untrusted uploads.

## Decision
- FastAPI + Pydantic v2. Business routes under `/api/v1`; `/health` is unversioned.
- Endpoints:

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/v1/scans` | Upload `.tf/.yaml/.yml/.json` files or `.zip` (multipart field `files`), run and store a scan. `201` + `Location`. |
| GET | `/api/v1/scans` | List scans, newest first (`source_name`, `status`, `limit`, `offset`). |
| GET | `/api/v1/scans/{scan_id}` | Summary with risk breakdown, gate result and parse errors. |
| GET | `/api/v1/scans/{scan_id}/findings` | Findings; filters `severity` (repeatable), `min_severity`, `rule_id` (repeatable), `file`, `resource_type`, paging. |
| GET | `/api/v1/scans/{scan_id}/report.sarif` | SARIF 2.1.0 download. |
| GET | `/api/v1/rules` | Active baseline. |
| GET | `/api/v1/stats/trend` | Completed-scan risk trend, oldest first. |
| GET | `/health` | Liveness + database probe (`503` when the database is down). |

- **Thin handlers.** Routers validate HTTP input and call application use cases
  (`ScanService`, `QueryService`, `ReportService`, `PolicyService`) through the `ApiServices`
  bundle built by `auditor.bootstrap.asgi`. No scanning, policy or ORM code in `auditor/api`
  (enforced by import-linter: `api` may not import `adapters`).
- **Errors.** One shape everywhere: `{"error": {"code", "message", "details"}}`. Codes are
  stable (`unsupported_file_type`, `unsafe_archive`, `payload_too_large`, `scan_not_found`,
  `validation_error`, `unauthorized`, ...). Unexpected exceptions return a generic `500`; no
  stack traces, SQL or server paths reach clients.
- **Uploads** (`auditor/api/uploads.py`): 5 MB total by default (`AUDITOR_MAX_UPLOAD_BYTES`),
  checked from `Content-Length` before the body is read and again while reading. Extension
  allow-list, UTF-8 text only. ZIPs: reject traversal (`..`, absolute, drive letters,
  backslashes), symlinks, encrypted entries, nested archives, unsupported files, more than
  `AUDITOR_MAX_FILES_PER_SCAN` files, ratio above 100:1 and more than 20 MB expanded (bounded
  reads). Files are written below a fresh `mkdtemp` directory with sanitised names; it is
  removed in a `finally`, success or failure. Parse failures are listed in the scan's
  `errors` and the remaining files are still scanned.
- **CORS** limited to `AUDITOR_CORS_ORIGINS` (default the local dashboard), `GET`/`POST`,
  headers `X-API-Key` and `Content-Type`, no credentials; wildcards are refused.
- **Auth.** Optional `X-API-Key`, enabled by setting `AUDITOR_API_KEY` (min 16 chars,
  compared in constant time). No key is hardcoded; unset means unauthenticated and a warning
  is logged. `/health` stays open and reveals nothing sensitive.
- Security headers: `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`,
  `Cache-Control: no-store` on API responses.
- **Clients.** `auditor.cli.api_client.AuditorApiClient` (CLI `push`) and
  `dashboard.api_client.DashboardApiClient` call only these endpoints. The dashboard package
  never imports `auditor` (tested).

## Consequences
+ OpenAPI (`/docs`, `/openapi.json`) with descriptions, examples and the API-key scheme.
+ The same validation and limits apply to every client.
- Scans run synchronously in the request (fine for the 5 MB cap); large repositories would need
  a job queue.
- A single shared API key is not production access control. **Future hardening:** OIDC/SSO,
  per-user RBAC (viewer/scanner/admin), tenant isolation, rate limiting, audit logging and
  key rotation. Breaking changes require `/api/v2`.

## Alternatives
GraphQL (unneeded flexibility), gRPC (poor fit for browser and ad-hoc use), Flask (less
validation built in).
