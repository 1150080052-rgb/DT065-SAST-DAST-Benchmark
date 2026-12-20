# ZAP Alert Coverage

Dataset: OWASP Benchmark 1.2
Tool: OWASP ZAP 2.17.0

| Expected label | Total testcases | With filtered alerts | Without filtered alerts |
|---|---:|---:|---:|
| Vulnerable (true) | 1415 | 491 | 924 |
| Not vulnerable (false) | 1325 | 448 | 877 |

Interpretation:
Filtered alerts occur in both vulnerable and non-vulnerable testcases.
Alert presence alone is not a valid vulnerability classification.
These counts describe alert coverage only; they are not TP, FP, FN, or TN.
CWE-level matching and manual validation are required for performance metrics.
