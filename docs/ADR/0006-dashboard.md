# ADR-0006: Streamlit dashboard as a pure REST client

Status: Accepted (implemented v0.7) · Date: 2026-12-12

## Context
A results dashboard is required quickly, in Python, with charts.

## Decision
- Streamlit + Plotly in a separate top-level `dashboard/` package.
- The dashboard calls `/api/v1` only through `dashboard/api_client.py` (httpx). It never imports
  `auditor` and holds no database credentials (enforced by an architecture test).

- Layout (`dashboard/app.py`): sidebar with API status and scan picker; tabs **Upload & Scan**,
  **Risk Overview** (Plotly gauge, grade, gate, severity tiles), **Findings** (severity / rule /
  file filters sent to the API, expandable rationale, remediation and "suggested fix (not
  applied)"), **Analysis** (by severity, top failing rules, risk by file) and **Trend**.
- Pure logic lives in `dashboard/helpers.py` (severity palette, upload pre-check, error
  classification, aggregation, Markdown escaping) and `dashboard/charts.py` (figures), so it is
  unit-tested without Streamlit. An AppTest smoke test covers the API-down state.
- States: API unreachable (stop with retry), degraded database, no scans yet, no findings, no
  matches for filters, upload validation errors (client pre-check plus the API's structured
  errors), spinners while loading.
- Configuration: `AUDITOR_API_BASE_URL` (default `http://127.0.0.1:8000`) and optional
  `AUDITOR_API_KEY`; `.streamlit/config.toml` binds to `127.0.0.1`, caps uploads at 5 MB and
  disables usage statistics.
- Wording: findings are recommendations; nothing says or implies a fix was applied. API text
  is Markdown-escaped before display, and the only raw HTML is the static severity tiles.

## Consequences
+ Single enforcement point for auth, validation and audit; independently deployable UI.
+ Fast to build; Python-only team.
- Limited UI customisation and per-session reruns; a React SPA could replace it later against the same API.

## Alternatives
Server-rendered FastAPI templates (couples UI to API process), React SPA (more effort),
Grafana (needs direct DB access, breaks the boundary).
