# Changelog

## v0.1.0 — 2026-12-03
- Initial release.
- Full OWASP API Security Top 10 2023 coverage (API1–API10) in one CLI:
  BOLA, Broken Authentication (incl. JWT alg-none/expired), BOPLA /
  Excessive Data Exposure + Mass Assignment, Rate Limiting, BFLA, Sensitive
  Business Flows, SSRF (safe same-host canary only), Security
  Misconfiguration, Improper Inventory Management, Unsafe Consumption of APIs.
- Safety gate first: `--authorized` + `--scope-file`, or `--i-own-this-lab`
  for the localhost lab; private IPs and cloud metadata refused by default.
- Two-account proof model (Account A owner vs Account B attacker), bounded
  samples (max 5 IDs), redacted evidence, no destructive actions.
- Reports in JSON, Markdown and client-ready HTML, with CWE/OWASP mapping,
  remediation and a fix snippet per finding.
- Deliberately vulnerable FastAPI demo lab (`lab/`) + `demo.sh` producing
  `examples/sample-report.{json,md,html}`.
- pytest suite covering parser, BOLA logic, JWT checks, reports/redaction
  and the scope gate; GitHub Actions CI.
