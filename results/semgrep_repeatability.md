# Semgrep Repeatability Experiment

- Tool: Semgrep 1.180.0
- Dataset: OWASP Benchmark Java 1.2
- Runs: 3
- Findings per run: 2404, 2404, 2404
- Mean scan time: 46.38 seconds
- Minimum scan time: 45.87 seconds
- Maximum scan time: 46.69 seconds
- Time range: 0.82 seconds
- Exit codes: 0, 0, 0

## Interpretation
The three runs produced the same number of findings in this environment.
Scan time varied slightly. This supports run-to-run consistency for this setup,
but does not establish detection accuracy or generalize to other environments.
The previous pilot reported 2,409 findings, whereas these repeated runs reported
2,404. The difference is explained under "Configuration discrepancy" below.

## Configuration discrepancy
The initial pilot reported 2,409 findings, while three repeated scans using
Semgrep 1.180.0 with `--config auto` each reported 2,404 findings.
Rule-level comparison shows differences in the rule sets/findings, so these
runs are not assumed to share an identical effective configuration.
The repeatability experiment therefore uses only the three repeated runs
(2,404 findings each; mean time 46.38 seconds). The initial pilot is retained
as a separate historical artifact and is not pooled with repeat-run metrics.
For strict reproducibility, the effective rule set should be pinned and saved.
