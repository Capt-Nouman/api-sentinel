# API Sentinel 🛡️

**Full OWASP API Security Top 10 2023 auditor — in one CLI, for authorized testing only.**

[![CI](https://github.com/Capt-Nouman/api-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/Capt-Nouman/api-sentinel/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)
[![Tests: 30 passed](https://img.shields.io/badge/tests-30%20passed-brightgreen.svg)](tests/)
[![OWASP API Top 10 2023](https://img.shields.io/badge/OWASP-API%20Top%2010%202023-orange.svg)](https://owasp.org/API-Security/editions/2023/en/0x11-t10/)

> ⚠️ **Authorized testing only.** API Sentinel refuses to run without proof of
> authorisation (`--authorized` + `--scope-file`, or `--i-own-this-lab` for
> your own localhost lab). It never scans a target you do not own or have
> explicit written permission to test. See [SECURITY.md](SECURITY.md).

## What it is

Most open-source API tools cover *one* risk well — BOLA, or headers, or recon.
A client hiring a penetration tester does not want one check; they want the
whole OWASP API Top 10 answered, with evidence and a fix for each finding.

API Sentinel does all ten in a single run, with a two-account proof model
(Account A owns the object, Account B tries to take it), bounded samples,
and a client-ready report in JSON, Markdown and HTML.

## Verified results

Against the included demo lab (`lab/`, deliberately vulnerable, `127.0.0.1` only),
one run produces:

| Severity | Findings |
|---|---|
| Critical | 2 |
| High | 4 |
| Medium | 5 |
| Low | 2 |
| Info | 2 |
| **Total** | **15 (12 confirmed)** |

Example: the first critical finding proves BOLA — Account B reads Account A's
order at `GET /api/orders/1` with HTTP 200. See the full demo output:
[`examples/sample-report.md`](examples/sample-report.md) and
[`examples/sample-report.html`](examples/sample-report.html).

Test suite: **30 passed, 0 failed** (`pytest tests/`).

![Sample scan report — 15 findings, 12 confirmed](docs/screenshots/sample-report.png)

![Demo run — 30 tests passed, 15 findings](docs/screenshots/demo-terminal.png)

## What it checks (OWASP API Security Top 10 2023)

| Check | Risk | What it proves |
|---|---|---|
| API1 | Broken Object Level Authorization (BOLA) | Account B reads Account A's object (CWE-639) |
| API2 | Broken Authentication | JWT `alg: none`, missing/expired token accepted; unauthenticated access (CWE-347/862) |
| API3 | Broken Object Property Level Authorization | Excessive data exposure + mass assignment (`role`/`isAdmin`) (CWE-213/915) |
| API4 | Unrestricted Resource Consumption | No rate limiting on login (8-request bounded probe, no 429) (CWE-400) |
| API5 | Broken Function Level Authorization (BFLA) | Non-admin calls an admin endpoint (CWE-285) |
| API6 | Sensitive Business Flows | Negative quantity / zero price; coupon redeemed twice (CWE-840) |
| API7 | Server Side Request Forgery (SSRF) | URL-taking endpoint fetches a same-host canary — never a metadata IP (CWE-918) |
| API8 | Security Misconfiguration | Missing security headers, CORS `*`, verbose stack trace (CWE-693/942/209) |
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
(see `examples/scope-example.txt`).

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
# 30 passed
```

CI runs the same suite on every push (`.github/workflows/ci.yml`).

## Roadmap

- v0.2: GraphQL introspection + BOLA for GraphQL; Burp-compatible evidence export
- v0.3: CI gate mode + SARIF output; OpenAPI 3.1 / async API inventory diffing
- v1.0: stable CLI, PyPI release, Zenodo DOI (see `.zenodo.json` / `CITATION.cff`)

PyPI and Zenodo publication are planned, not yet published.

## Citation

If you use or cite this work, see [`CITATION.cff`](CITATION.cff).
Before publishing to Zenodo, replace the placeholder ORCID in
`CITATION.cff` with your real one.

## Author

**Nouman Majeed** — Computer Science student, ISC2 CC Certified, Founder @ Tahmeer Tech,
Muzaffarabad, Azad Kashmir, Pakistan.
GitHub: https://github.com/Capt-Nouman
LinkedIn: https://www.linkedin.com/in/nouman-majeed/

## License

MIT — see [LICENSE](LICENSE).
