Manual validation - OWASP Benchmark / ZAP
Testcase: BenchmarkTest00736
Expected CWE: CWE-614
Expected label: true
Source evidence: cookie.setSecure(false)
Related setting: cookie.setHttpOnly(true)
ZAP alert: Cookie Without Secure Flag
Alert CWE: 614
Conclusion: Manual source-code validation agrees with the dataset label and ZAP alert.
Limitation: This validates one testcase only; it does not establish overall DAST performance.
