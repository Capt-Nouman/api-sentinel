# Changelog

## v0.2.0 — 2026-12-04
- Real-endpoint discovery (default on, `--no-crawl` to skip): homepage,
  robots.txt and sitemap.xml (same host only) yield the target's real
  `/api/...`, `/wp-json/...`, `/graphql` and spec paths, tested alongside
  the spec / manual list / wordlist.
- Rate-limit check fixed: a 404-only login probe is now reported as
  "not testable" (info, unconfirmed) instead of a false "no rate limiting"
  finding; the finding is only raised when the login endpoint answers
  (e.g. 401) and never returns 429, and is now confirmed.
- API8 expanded: per-URL header checks (homepage + /api/health), CORS
  probed with a real Origin header, plain-HTTP targets, server-version
  disclosure, weak session-cookie flags, and `/.env` / `/.git/HEAD`
  exposure (content-marker proof only — HTTP 200 + HTML is not proof).
- Demo lab now yields 17 findings (15 confirmed), was 15 (12 confirmed).
- Tests: 42 passed (was 30).
- Safety gate UNCHANGED: `--authorized` + `--scope-file` (or
  `--i-own-this-lab`) still required; API1/API5 still need two real test
  accounts and are never guessed.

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
