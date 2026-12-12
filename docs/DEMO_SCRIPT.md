# Demo script: 7-minute reviewer presentation

This script goes with [FINAL_PRESENTATION.pptx](FINAL_PRESENTATION.pptx); the slide text is in
[FINAL_PRESENTATION.md](FINAL_PRESENTATION.md). It plays the slides and the live demo in 6:50,
leaving a few seconds of slack.

Every expected result below was measured on 12 December 2026 and recorded in
[evidence/demo-run-2026-12-12.txt](evidence/demo-run-2026-12-12.txt). If a number on screen
differs, say so; don't read the slide value instead.

## Before you present (about 5 minutes, not timed)

Run these from the repository root in PowerShell, one per terminal.

1. **Terminal 1: database and API**

   ```powershell
   .\tasks.ps1 init-db; .\tasks.ps1 seed; .\tasks.ps1 run-api
   ```

   Wait for `Uvicorn running on http://127.0.0.1:8000`.
2. **Terminal 2: dashboard**

   ```powershell
   .\tasks.ps1 run-dashboard
   ```

3. **Terminal 3: CLI**, used live. Change to the repository root and leave it open.
4. **Browser tabs, in this order:**
   1. http://127.0.0.1:8000/docs
   2. http://127.0.0.1:8501 (should show "API connected")
   3. The deck, in slideshow mode.
5. **Quick check.** This should print `{"status":"ok", ...}`:

   ```powershell
   curl.exe http://127.0.0.1:8000/health
   ```

6. **Fallback.** If anything fails, present slide 8 (real screenshots) and the results table on
   slide 9 instead of the live steps, and say that you are doing so.

## Timeline

| Time | Slide | What to do and say |
|---|---|---|
| 0:00 | 1 Title | "The challenge: a Python, API-first security tool with a free database and a dashboard, built only by prompting one AI tool. Ours catches cloud misconfigurations in infrastructure code before anything is deployed." |
| 0:20 | 2 Problem | Point at the snippet. "This is from our insecure sample: SSH open to the whole internet. In IaC, that one line gets copied and deployed automatically. We want it caught in review." |
| 0:50 | 3 Solution | Walk the pipeline. "Upload, parse, normalise, evaluate, score, store, report. Static analysis only: it never touches a cloud account and never edits your files." |
| 1:20 | 4 Architecture | "Hexagonal. The domain uses only the standard library. The API, CLI and dashboard are adapters, and the dashboard only talks HTTP. Import-linter enforces this: 3 contracts kept, 0 broken." |
| 1:55 | 5 Multi-cloud | "AWS is implemented. Azure and GCP resources are already recognised and tagged, but there are no rules for them yet, so zero findings there means not checked. No live cloud connections." |
| 2:25 | 6 Parsers | "Terraform and CloudFormation describe the same RDS database differently; both become one resource type, so each rule is written once. Rules are YAML data; the logic is in registered checks." |
| 2:55 | 7 Rules and score | "12 rules, including the two the challenge names, public S3 and public SSH. The score saturates between 0 and 100. It ranks work; it is not a compliance percentage." |
| 3:25 | 9 Demo story | Switch to the live demo (next section). Skip slide 8 unless the demo fails. |
| 5:15 | 10 Testing | "489 tests, 92.36% branch coverage, and CI fails below 80%. Then the limits, read out: static only, AWS rules only, pattern-based secret detection, one optional API key." |
| 5:45 | 11 Workflow | "One tool end to end: Claude Code, 13 prompts, all in prompts.md. MVP built by 1 h 51 m." Name two fixes the agent found itself, such as the chunked-upload size bypass and the stripped assert. "There's no git history, so 'no manual edits' is a process record, not a proof." |
| 6:25 | 12 Close | "Proven today, and what comes next. The code is public under MIT on GitHub (amman2302/andela-enterprise-security-guardrail-auditor). Thank you; questions?" Stop by 6:50. |

## Live demo (3:25 to 5:15, 110 seconds)

| Time | Action | Expected result |
|---|---|---|
| 3:25 | **Dashboard → Upload & Scan.** Choose `samples/terraform/insecure.tf`, source name `demo`, then **Scan**. | Scan completed: **12 findings, 87/100, grade F, gate failed** |
| 3:45 | Open **Risk Overview**. | Gauge at 87, tiles show critical 2, high 7, medium 3 |
| 3:55 | Open **Findings**. Filter severity to HIGH, then expand **AWS-S3-001**. | Remediation: remove public ACLs, restrict bucket policy principals, enable S3 Block Public Access. Suggested fix is labelled **not applied**. Also point at **AWS-EC2-001** (SSH, line 25) |
| 4:20 | **Upload & Scan** again with `samples/terraform/secure.tf`. | **0 findings, 0/100, grade A, gate passed**. Say: "87 to 0, F to A." |
| 4:35 | Open **Trend**. | Both new scans appear after the seeded history |
| 4:45 | **Terminal 3:** run the two commands below. | First shows `Gate FAILED` (risk score 87, grade F) and **1**; second shows `Gate PASSED` and **0**. Say: "This is what a CI job sees." |
| 5:05 | **Browser → /docs.** Scroll the operations. | `POST /api/v1/scans`, findings, `report.sarif`, rules, trend, health |

The two CLI commands for 4:45, run one after the other:

```powershell
.venv\Scripts\guardrail scan samples\terraform\insecure.tf; $LASTEXITCODE
```

```powershell
.venv\Scripts\guardrail scan samples\terraform\secure.tf; $LASTEXITCODE
```

If there is time, or a reviewer asks about CloudFormation, run this. It should show
`Gate FAILED`, risk score 87, grade F, then print 1:

```powershell
.venv\Scripts\guardrail scan samples\cloudformation\insecure.yaml; $LASTEXITCODE
```

## Likely questions

| Question | Short answer and evidence |
|---|---|
| Is the 0 for secure.tf real, or just no rules? | Real: secure.tf has 11 AWS resources that all 12 rules evaluate. The insecure twin trips all 12. See `tests/unit/policy/test_samples_end_to_end.py`. |
| Do Azure and GCP work? | They are parsed and tagged, but there are no rules yet, so they are not evaluated. This is stated on slide 5. |
| Can a secret leak into a finding? | No. Values are redacted at the parser boundary. The demo password appears 0 times in all findings and SARIF (evidence file, secret check). |
| Does it change my files? | Never. A test checks the sample files are byte-identical after a scan, and suggested fixes are labelled "not applied". |
| How do you know there were no manual edits? | It is recorded in the process: every change came from the agent through 13 prompts. Without git history this cannot be proven, and [REQUIREMENTS_TRACEABILITY.md](REQUIREMENTS_TRACEABILITY.md) marks it NOT VERIFIED. |
| Is Docker tested? | `docker compose config` is valid, but the containers have not run on this PC because Docker Desktop fails to start. Marked NOT VERIFIED. |

## After the demo

Press Ctrl+C in terminals 1 and 2. The demo scans stay in `auditor.db`, which is git-ignored;
delete it to start fresh.
