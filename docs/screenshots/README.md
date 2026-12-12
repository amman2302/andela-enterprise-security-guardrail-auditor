# Screenshots

Captured on 2026-12-12 from the review demo (see docs/evidence/). To recapture, use a seeded local demo (`.\tasks.ps1 demo` or `docker compose up` followed by
`docker compose exec api python scripts/seed.py`), at a 1440×900 browser window, and save them
here with exactly these names so the root README links resolve.

| File | What to capture |
|---|---|
| `01-upload-scan.png` | Upload & Scan tab after uploading `samples/terraform/insecure.tf` |
| `02-risk-overview.png` | Risk Overview: gauge (87, grade F), gate failed banner, severity tiles |
| `03-findings.png` | Findings tab with one finding expanded to show "Suggested fix (not applied)" |
| `04-analysis.png` | Analysis tab: findings by severity, rule and file |
| `05-trend.png` | Trend tab after seeding (7 days of scans) |
| `06-cli.txt` | `guardrail scan samples\terraform\insecure.tf` output (text) |
| `07-openapi.png` | Swagger UI at `http://127.0.0.1:8000/docs` |

Screenshots must not show real infrastructure code, account IDs, API keys or internal hostnames.
