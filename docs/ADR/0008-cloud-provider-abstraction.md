# ADR-0008: Cloud-provider abstraction via normalised resource types

Status: Accepted · Date: 2026-12-12 · Amended: 2026-12-12 (replaces the earlier
"canonical category + provider normaliser port" design, before any code depended on it)

## Context
AWS, Azure and GCP name similar resources differently, and the same AWS resource has
different names per format (`aws_db_instance` in Terraform, `AWS::RDS::DBInstance` in
CloudFormation). Rules must be written once per control, and the evaluation core must stay
cloud-agnostic. Live inventory is a future input.

## Decision
- The domain `Resource` carries `provider`, a **normalised** `resource_type` and the original
  `native_type`.
- Convention: `<provider>_<service>_<resource>` in lower_snake_case, following Terraform naming
  where unambiguous (`aws_s3_bucket`, `aws_security_group`, `aws_rds_instance`,
  `aws_ebs_volume`, `aws_iam_policy`, `aws_cloudtrail`). Defined as data in
  `auditor/domain/resource_types.py`, with a Terraform alias table and a CloudFormation map.
- Unmapped native types get a deterministic fallback name and are marked unsupported.
- The provider is derived from the type prefix; rules target normalised types and may pin a provider.
- Parsers (one per format) normalise directly; there is no separate provider-normaliser port.
  This was simplified on request: a second port added indirection without a second implementation.
- Future live inventory adapters (boto3, Azure SDK, Google Cloud SDK) will produce the same
  `Resource`. SDKs are forbidden in the core by import contracts.

## Consequences
+ One rule covers Terraform and CloudFormation; names are familiar to Terraform users.
+ A new cloud is convention rows plus YAML rules; no domain logic, evaluator or use-case change.
- Attribute names still follow each format (`publicly_accessible` vs `PubliclyAccessible`), so
  rules address format-specific paths until an attribute-mapping layer is added.
- Some providers have no Terraform-style name for a resource; the fallback convention covers it.

## Alternatives
Abstract categories (`storage.bucket`): more portable across clouds but unfamiliar and lossy.
Per-provider engines: duplication. Evaluating native types directly: rules not portable across formats.
