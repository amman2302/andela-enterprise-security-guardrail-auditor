# Security baseline (policy-as-code)

`rules/baseline.yaml` holds the rules as **data**. Each rule names a **registered check**
(Python, in `auditor/adapters/checks/`) and passes it parameters. Adding a rule that reuses an
existing check needs no code; a new kind of check is a new `CheckPort` implementation
registered in the composition root.

## Rule schema

| Field | Required | Notes |
|---|---|---|
| `id` | yes | `AWS-S3-001` style, unique |
| `title` | yes | |
| `enabled` | yes | disabled rules are skipped and listed in the evaluation result |
| `severity` | yes | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO` |
| `provider` | yes | `aws`, `azure`, `gcp`, `generic` or `"*"` |
| `resource_type` | yes | normalised type (`aws_s3_bucket`, see `auditor/domain/resource_types.py`) or `"*"` |
| `check.name` / `check.parameters` | yes | must match a registered check and its declared parameters |
| `rationale`, `remediation` | yes | copied onto every finding |
| `fix.guidance`, `fix.snippet`, `fix.language` | no | guidance only, never executed |
| `frameworks` | no | list of `{framework, control}` |
| `version` | yes | rule version `MAJOR.MINOR.PATCH` |

Top level: `schema_version: 1`, `name`, `version`, optional `description`, `rules`.

Validation is strict: unknown keys, bad severities, duplicate ids, unknown checks (for enabled
rules) and invalid parameters all fail with a message naming the rule and field.

## Registered checks

| Check | Parameters | Used by |
|---|---|---|
| `s3_public_access` | `public_acls`, `check_bucket_policy` | AWS-S3-001 |
| `s3_encryption` | `require_kms` | AWS-S3-002 |
| `s3_versioning` | none | AWS-S3-003 |
| `sg_public_ingress` | `ports` or `all_ports`, `public_cidrs` | AWS-EC2-001/002/003 |
| `rds_public_access` | none | AWS-RDS-001 |
| `rds_storage_encryption` | none | AWS-RDS-002 |
| `ebs_encryption` | none | AWS-EBS-001 |
| `iam_wildcard_action_resource` | `action_patterns` | AWS-IAM-001 |
| `cloudtrail_enabled` | `require_trail` | AWS-CT-001 (scan-scoped) |
| `hardcoded_secrets` | `min_length`, `include_medium_confidence` | GEN-SEC-001 |

Framework mappings are informative cross-references; confirm them against the benchmark
version you are assessed against. See [docs/LIMITATIONS.md](../docs/LIMITATIONS.md).
