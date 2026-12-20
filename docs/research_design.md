# DT065 - Research Design

## 1. Research objective
Evaluate the detection coverage and false-positive behavior of Semgrep (SAST) and OWASP ZAP (DAST) on OWASP Benchmark Java 1.2.

## 2. Research questions
- RQ1: How well does Semgrep identify vulnerable testcases in OWASP Benchmark Java 1.2 under testcase-level baseline classification?
- RQ2: What types of alerts does OWASP ZAP produce when scanning the benchmark web application, and how many can be validated against expected CWE labels?
- RQ3: How does CWE-aware matching and manual validation change the interpretation of raw tool findings?

## 3. Hypotheses
- H1: Semgrep achieves higher testcase-level detection recall than precision under the initial any-finding baseline.
- H2: Treating every ZAP alert as a vulnerability produces misleading performance estimates because generic alerts occur on both vulnerable and safe testcases.
- H3: CWE mapping and manual review reduce the number of findings that can legitimately be counted as true positives.

## 4. Evaluation objects
- Dataset: OWASP Benchmark Java 1.2, 2,740 testcases.
- SAST: Semgrep 1.180.0.
- DAST: OWASP ZAP 2.17.0.
- Ground truth: expectedresults-1.2.csv.

## 5. Metrics
For validated binary testcase classification:
- Precision = TP / (TP + FP)
- Recall = TP / (TP + FN)
- F1 = 2 * Precision * Recall / (Precision + Recall)
- Specificity = TN / (TN + FP)

A testcase is not a true positive merely because a tool reports any alert. Findings must be relevant to the testcase and vulnerability category. ZAP alert coverage is reported separately until validated classification is possible.

## 6. Baseline results (preliminary)
Semgrep any-finding baseline:
- TP=1273, FP=560, FN=142, TN=765
- Precision=69.45%, Recall=89.96%, F1=78.39%, Specificity=57.74%

These values are preliminary and may include unrelated findings. They must not be presented as fully validated tool performance.

ZAP:
- Scan completed as a partial pilot.
- One finding manually verified: BenchmarkTest00736, CWE-614.
- Overall TP/FP/FN/TN and performance metrics remain unvalidated.

## 7. Reproducibility and limitations
1. Record dataset release, repository commit, and checksum.
2. Record tool versions and scan configuration.
3. Preserve raw tool output and derived CSV files.
4. Document alert normalization and CWE mapping rules.
5. Manually review a sample of findings and record evidence.
6. Avoid counting generic alerts as vulnerabilities without validation.
7. The selected main paper is a survey; this project evaluates tools on OWASP Benchmark rather than reproducing one specific deep-learning model.
