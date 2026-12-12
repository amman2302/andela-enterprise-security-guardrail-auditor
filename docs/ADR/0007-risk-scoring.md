# ADR-0007: Transparent, configurable weighted-severity risk score

Status: Accepted (revised for prompt 5: weights, K, grades and gate moved to configuration) ·
Date: 2026-12-12

## Context
Stakeholders want one number per scan to prioritise work and a CI gate to stop risky changes.
Opaque scores erode trust, so every part of the number must be explainable, and the scale must
not be mistaken for a compliance percentage.

## Decision
`WeightedSeverityScorer` (method `weighted-severity-v2`) implements the `RiskScorer` port and is
driven by `rules/scoring.yaml` (strictly validated, `yaml.safe_load`):

- **Weights** (configurable): CRITICAL 10, HIGH 7, MEDIUM 4, LOW 1, INFO 0.
- `weighted_sum = Σ weight(finding.severity)` over all findings of the scan.
- `risk_score = round(100 × (1 − e^(−weighted_sum / K)))`, rounding half up, clamped 0–100.
  `K` is configurable (default **40**: `weighted_sum = K` gives 63).
- **Grades** (configurable bands, inclusive upper bound): A ≤ 10, B ≤ 30, C ≤ 50, D ≤ 70,
  F ≤ 100. Zero findings (or INFO only) always give 0 / A.
- **CI gate** (configurable): fail if `score > gate.max_score` (default 50) or any finding is at
  or above `gate.fail_on_severity` (default CRITICAL). Either criterion can be `null`.
- Output: score, grade, gate result with reasons, weighted total, and breakdowns of the weighted
  sum by severity, file and rule. Breakdowns are linear; per-item *score* points are not reported
  because the curve is non-linear.
- Deterministic: findings aggregated in sorted order with `math.fsum`; breakdowns sorted.

### Calibration (baseline 1.0.0)
| Input | Findings | Weighted | Score | Grade | Gate |
|---|---|---|---|---|---|
| `samples/*/secure.*` | 0 | 0 | 0 | A | pass |
| `tests/fixtures/secure_template.json` | 3 (1 HIGH, 2 MEDIUM) | 15 | 31 | C | pass |
| `samples/*/insecure.*` (each) | 12 (2 C, 7 H, 3 M) | 81 | 87 | F | fail |
| one CRITICAL / HIGH / MEDIUM / LOW | 1 | 10 / 7 / 4 / 1 | 22 / 16 / 10 / 2 | B / B / A / A | fail / pass / pass / pass |

`K = 40` was chosen so a deliberately insecure template lands in F, a single isolated finding
stays at A or B (it is a fix, not an emergency grade), and the gate still blocks any CRITICAL.
These numbers are pinned by calibration tests; changing the configuration requires updating
them deliberately.

## Consequences
+ Explainable, bounded, deterministic and monotonic: adding a finding never lowers the score,
  and fixing one never raises it.
+ Teams tune weights, K, bands and gate without code.
- Saturates: beyond ~F, more findings change the score little (the breakdowns still show them).
- Ignores asset criticality, exposure and exploitability; many low findings can outweigh one
  high. It is a **prioritisation indicator, not a compliance percentage, a breach probability or
  proof of security**.

## Alternatives
Simple counts (no severity signal), linear capped sum (hits 100 too early), CVSS per finding (not
designed for misconfigurations), ML scoring (opaque, no training data). The previous log-damped
per-rule variant (v1) was dropped for the simpler, documented formula requested in prompt 5.
