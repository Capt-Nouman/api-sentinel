# API Sentinel

**OWASP API Security Top 10 2023 auditor — one CLI, authorized testing only.**

[![CI](https://github.com/Capt-Nouman/api-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/Capt-Nouman/api-sentinel/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)
[![Tests: 42 passed](https://img.shields.io/badge/tests-42%20passed-brightgreen.svg)](tests/)
[![OWASP API Top 10 2023](https://img.shields.io/badge/OWASP-API%20Top%2010%202023-orange.svg)](https://owasp.org/API-Security/editions/2023/en/0x11-t10/)

> ⚠️ **Authorized testing only.** API Sentinel refuses to run without proof of
> authorisation (`--authorized` + `--scope-file`, or `--i-own-this-lab` for
> your own localhost lab). It never scans a target you do not own or have
> explicit written permission to test. See [SECURITY.md](SECURITY.md).

## What it is

Most free API tools check one thing — BOLA, or headers, or recon. I wanted
one tool that answers the whole OWASP API Top 10 in a single run, with proof
for each finding and a fix to go with it.

API Sentinel does all ten in one run, with a two-account proof model
(Account A owns the object, Account B tries to take it), bounded samples,
and a report in JSON, Markdown and HTML.

## Verified results

Against the included demo lab (`lab/`, deliberately vulnerable, `127.0.0.1` only),
one run produces:

| Severity | Findings |
|---|---|
| Critical | 2 |
| High | 4 |
| Medium | 7 |
| Low | 2 |
| Info | 2 |
| **Total** | **17 (15 confirmed)** |

Example: the first critical finding proves BOLA — Account B reads Account A's
order at `GET /api/orders/1` with HTTP 200. See the full demo output:
[`examples/sample-report.md`](examples/sample-report.md) and
[`examples/sample-report.html`](examples/sample-report.html).

Test suite: **42 passed, 0 failed** (`pytest tests/`).

![Sample scan report](docs/screenshots/sample-report.png)

![Demo run](docs/screenshots/demo-terminal.png)

## What's new in v0.2.0

- **Real-endpoint discovery (default on).** Before checking, the tool reads
  the target's own homepage, `robots.txt` and `sitemap.xml` (same host
  only, safe GETs) and tests the real API paths it finds there — `/api/...`,
  `/wp-json/...`, `/graphql`, spec docs — instead of only the built-in
  wordlist. Use `--no-crawl` to skip it.
- **Rate-limit findings are now evidence-checked.** The old version reported
  "no rate limiting" whenever no 429 appeared — even when the login endpoint
  did not exist at all (all 404s). Now a 404-only probe reports "login
  endpoint not found — rate limiting not testable" (info, unconfirmed), and
  a missing-rate-limit finding is only raised when the endpoint actually
  answers (e.g. 401) and never says 429.
- **API8 expanded.** Headers are now checked per URL (homepage *and*
  `/api/health`, each with its own status), CORS is probed with a real
  `Origin` header, and new checks cover plain-HTTP targets, server-version
  disclosure, weak session-cookie flags, and publicly readable `/.env` and
  `/.git/HEAD` (only when the content proves it — a 200 + HTML page is not
  proof).

## Honest limits

- **API1 (BOLA) and API5 (BFLA) still need two real test accounts.**
  Without `API_SENTINEL_TOKEN_A` and `API_SENTINEL_TOKEN_B` (two different
  accounts you own, with written permission), those checks are skipped —
  the tool will not guess their results. Get the accounts (or a real
  OpenAPI spec, `--spec`) from the asset owner first.
- A scan only tests the endpoints it knows: spec > manual list > crawl >
  wordlist. If the target's real API is not in any of those, it is untested,
  not clean — the report says so where it applies.

## What it checks (OWASP API Security Top 10 2023)

| Check | Risk | What it proves |
|---|---|---|
| API1 | Broken Object Level Authorization (BOLA) | Account B reads Account A's object (CWE-639) |
| API2 | Broken Authentication | JWT `alg: none`, missing/expired token accepted; unauthenticated access (CWE-347/862) |
| API3 | Broken Object Property Level Authorization | Excessive data exposure + mass assignment (`role`/`isAdmin`) (CWE-213/915) |
| API4 | Unrestricted Resource Consumption | No rate limiting on login — only when the login endpoint actually answers (8-request bounded probe, no 429); a 404-only probe is reported as "not testable", not as a finding (CWE-400) |
| API5 | Broken Function Level Authorization (BFLA) | Non-admin calls an admin endpoint (CWE-285) |
| API6 | Sensitive Business Flows | Negative quantity / zero price; coupon redeemed twice (CWE-840) |
| API7 | Server Side Request Forgery (SSRF) | URL-taking endpoint fetches a same-host canary — never a metadata IP (CWE-918) |
| API8 | Security Misconfiguration | Missing security headers (per URL), CORS `*` (probed with an Origin header), verbose stack trace, plain HTTP, server-version disclosure, weak cookie flags, exposed `/.env` / `/.git/HEAD` (CWE-693/942/209/319/200/614) |
| API9 | Improper Inventory Management | Deprecated `/api/v0` live; docs/spec publicly exposed (CWE-200) |
| API10 | Unsafe Consumption of APIs | Untrusted third-party data reflected raw (CWE-829) |

## What it does NOT do

- No credential stuffing, password guessing, or secret brute-forcing.
- No bulk ID enumeration (max 5 IDs by default, hard cap 20).
- No destructive actions (no DELETE, no state-changing admin action beyond a
  harmless field on your own lab account).
- No scanning of private IPs or cloud metadata (`169.254.169.254` is refused).
- No raw secrets in reports — tokens, passwords, emails and card-like values
  are redacted to `[REDACTED]`.

## Install

```bash
git clone https://github.com/Capt-Nouman/api-sentinel.git
cd api-sentinel
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

Requires Python 3.10+.

## Quickstart — demo lab (safe, localhost only)

```bash
bash demo.sh
# or manually:
#   python -m uvicorn lab.app:app --host 127.0.0.1 --port 8000 &
#   API_SENTINEL_TOKEN_A=alice-token API_SENTINEL_TOKEN_B=bob-token \
#     python -m api_sentinel --target http://127.0.0.1:8000 \
#       --spec examples/sample-openapi.json --i-own-this-lab \
#       --output examples/sample-report
```

The lab is **deliberately vulnerable by design** (fake data, `127.0.0.1` only).
Never deploy or expose it.

## Real (authorised) use

```bash
export API_SENTINEL_TOKEN_A="<account A token>"
export API_SENTINEL_TOKEN_B="<account B token>"   # a second test account you own
python -m api_sentinel --target https://api.example.com \
  --spec openapi.json --authorized --scope-file scope.txt \
  --output report
# Dry run first — lists what WOULD be tested, sends no attack traffic:
python -m api_sentinel --target https://api.example.com \
  --spec openapi.json --authorized --scope-file scope.txt --dry-run
```

Tokens come from environment variables, never from the command line or a
committed file. `--scope-file` lists one allowed host per line
(see `examples/scope-example.txt`). Without a `--spec`, the tool also
crawls the target's homepage / `robots.txt` / `sitemap.xml` for its real
API paths (same host only); pass `--no-crawl` to skip that.

## Output

`report.json`, `report.md` and `report.html` — severity counts, every finding
with OWASP/CWE mapping, redacted request/response evidence, remediation, and
an illustrative fix snippet. Exit code is 1 when a confirmed high/critical
finding exists (handy as a CI gate).

## Project layout

```
api_sentinel/        CLI + checks (API1–API10), scope gate, reporters
lab/                 Deliberately vulnerable FastAPI demo (127.0.0.1 only)
tests/               pytest: parser, BOLA, JWT, reports/redaction, scope gate
examples/            sample OpenAPI spec, endpoints, scope + config, sample reports
docs/                ARCHITECTURE.md, LINKEDIN-POST-DRAFT.md
```

## Testing

```bash
python -m pytest tests/ -q
# 42 passed
```

CI runs the same suite on every push (`.github/workflows/ci.yml`).

## Roadmap

- v0.3: GraphQL introspection + BOLA for GraphQL; Burp-compatible evidence export
- v0.4: CI gate mode + SARIF output; OpenAPI 3.1 / async API inventory diffing
- v1.0: stable CLI

## Author

**Nouman Majeed** — Computer Science student, ISC2 CC Certified, Founder @ Tahmeer Tech,
Muzaffarabad, Azad Kashmir, Pakistan.
GitHub: https://github.com/Capt-Nouman
LinkedIn: https://www.linkedin.com/in/nouman-majeed/

## License

MIT — see [LICENSE](LICENSE).
