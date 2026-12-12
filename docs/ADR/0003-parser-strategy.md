# ADR-0003: Parser strategy for Terraform and CloudFormation

Status: Accepted · Date: 2026-12-12 · Amended: 2026-12-12 (parsers implemented)

## Context
Inputs are untrusted files. Terraform uses HCL2; CloudFormation uses YAML with custom intrinsic
tags (`!Ref`, `!Sub`, ...) or JSON. Executing Terraform or resolving providers is out of scope and unsafe.

## Decision
- One `ParserPort` adapter per format: `supports(path)` (extension + content sniffing) and
  `parse(path) -> list[Resource]`. A `ParserRegistry` (application layer) picks the first
  parser that supports a file.
- Parsers normalise directly into the domain `Resource` using the domain type conventions,
  apply domain secret redaction, and record `source_file` and `source_line` (`None` when the
  line cannot be determined exactly; never guessed).
- Failures raise `ParseError(file, reason, hint, line, column)`, whose message never echoes
  file contents.
- Terraform: `python-hcl2` (pure parse). Variables, locals and modules are kept as unresolved
  expressions; rules that depend on them yield "unknown" rather than pass/fail.
- CloudFormation YAML: a `yaml.SafeLoader` subclass registering constructors for all intrinsic
  short-form tags, converting them to long form (`{"Fn::Sub": ...}`) so YAML and JSON normalise
  identically. Never `yaml.load` with the full loader.
- CloudFormation JSON: stdlib `json`. Detection via `AWSTemplateFormatVersion` or `Resources/*/Type: AWS::*`.
- Input validation (extensions, sizes, counts, UTF-8, zip traversal/bomb guards) runs before parsing.

## Consequences
+ Safe by construction, offline, fast.
- No cross-file module/variable resolution in MVP (Terraform plan JSON support is the future fix).

## Alternatives
Shelling out to `terraform show -json` (needs init/providers/network), `cfn-lint` as a library
(heavier, AWS-only), regex scanning (fragile).
