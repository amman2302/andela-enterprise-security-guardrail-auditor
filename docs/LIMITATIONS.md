# Limitations of static analysis and secret detection

The auditor reads IaC files offline. It never calls cloud APIs, runs `terraform plan`, or
executes code. That makes it safe and fast, and it also bounds what it can know. Treat its
output as a guardrail that catches common misconfigurations early, not as proof of compliance
or a certification of any framework.

## What static analysis cannot see

| Limitation | Effect | How the auditor responds |
|---|---|---|
| Variables, locals, module outputs, `jsonencode()`, data sources (`var.x`, `${...}`) | Real value unknown until plan/apply | Value becomes `UnresolvedValue`; checks return **UNKNOWN**, listed separately, never a finding |
| CloudFormation intrinsics (`!Ref`, `!Sub`, `!If`, `!GetAtt`) and conditions | Same | Same: UNKNOWN, not FAIL |
| Modules and nested stacks | Resources inside them are not expanded | Only resources declared in the scanned files are evaluated |
| Provider and account defaults (S3 default SSE-S3, EBS encryption-by-default, Block Public Access at account level, organization trails) | A missing setting may be safe in a given account | Rules report the *declared* configuration; remediation text explains the default. Tune or disable rules in `rules/baseline.yaml` |
| Resources managed outside the scanned files (console changes, other repositories, drift) | Not visible | CloudTrail absence (AWS-CT-001) is judged only against the scanned files and says so |
| Cross-resource links | Linked by reference (`aws_s3_bucket.b.id`, `!Ref Bucket`) or literal bucket name; dynamic links are missed | Unlinked standalone resources are not attributed to a parent |
| `count` / `for_each` / dynamic blocks | Evaluated once as written | Dynamic blocks are not expanded |
| Line numbers | Best effort from the resource header | `source_line` may be empty |
| Terraform JSON (`.tf.json`), Pulumi, CDK, Bicep, ARM | Not parsed in the MVP | Add a `ParserPort` adapter |

## Secret detection

The detector is deliberately **conservative in what it reports** and **broad in what it hides**.

- Parsers redact on load: any string under a secret-like key (password, secret, token, api_key,
  private_key, access_key, credential, connection_string) and any string matching a credential
  pattern (AWS access key id, PEM private key, GitHub and Slack tokens) is replaced by
  `***REDACTED***` before a `Resource` exists. Only metadata (path, detector, confidence, length,
  placeholder flag) is kept.
- GEN-SEC-001 reports high-confidence pattern matches always, and secret-like keys only when
  the value is at least `min_length` characters and not an obvious placeholder (`changeme`,
  `<password>`, `xxx`, `${...}`). References (`var.x`, `!Ref`, `{{resolve:...}}`) are never
  reported. Keys that name settings rather than secrets (`*_arn`, `*_id`, `*_name`,
  `*_length`, `*_ttl`, `manage_*`) are skipped.
- **Never stored or shown:** the value, any part of it, or its hash. Findings say *where*
  (attribute path) and *which detector*, so the owner can find and rotate it.

Known gaps:

- **False negatives:** secrets under neutral keys (`value`, `env`), high-entropy strings without
  a known prefix, base64/encoded secrets, secrets in comments, in `.tfvars`, in state files, or
  split across interpolations are not detected. There is no entropy analysis, by design, to
  keep false positives low.
- **False positives:** realistic-looking test values under secret-like keys are reported (a
  `min_length` guard and placeholder list reduce this). Documented example keys such as AWS
  `AKIA...EXAMPLE` still match the pattern.
- It is not a replacement for a dedicated scanner over the whole repository and its history
  (for example gitleaks or trufflehog) or for push protection.

## Risk score

The 0–100 risk score and A–F grade summarise the severity-weighted findings of one scan to help
prioritise work. They are **not** a compliance percentage, a probability of breach, or proof of
security: a score of 0 only means the baseline found nothing it can detect statically. The score
ignores asset criticality, exposure and exploitability, saturates near 100 (use the breakdowns
to compare very risky scans), and depends on the configured weights and K in
`rules/scoring.yaml`, so scores are comparable only between scans using the same configuration.

## Framework mappings

Mappings to CIS AWS Foundations, AWS Foundational Security Best Practices and NIST SP 800-53 are
informative cross-references to help triage. Control numbers differ between benchmark versions;
confirm them against the version you are assessed against. Passing these checks does not mean a
system is compliant with any framework.

## Fix guidance

Remediation text and snippets are suggestions. The auditor never applies them and never
modifies IaC files; review and test every change through your normal pipeline.

## API security

- Authentication is an optional single shared `X-API-Key` (set `AUDITOR_API_KEY`). With no key
  the API is open, which is only acceptable on a developer machine.
- There is no per-user identity, RBAC, tenant isolation, rate limiting or audit log yet. These
  are future hardening items (see ADR-0005) and are required before exposing the API beyond a
  trusted network.
- Scans run synchronously inside the request; the 5 MB upload cap keeps this bounded.
- Upload names are flattened by the CLI `push` client (`mod/b.yaml` becomes `mod__b.yaml`);
  upload a `.zip` to keep directory paths in findings.

## CLI and CI

- `guardrail scan` skips hidden directories (such as `.terraform`), `node_modules` and symlinks.
  JSON files that are not CloudFormation templates are reported as warnings, not failures.
- The CI workflow has not been run on GitHub from this environment (the project is not yet a
  git repository); it was checked for valid YAML and its gate commands were run locally.
- Code Scanning upload is off by default because it needs `security-events: write` and Code
  Scanning to be available on the repository.

