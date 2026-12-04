# Architecture

## Flow

```
CLI (api_sentinel/cli.py)
  → Safety gate (scope.py)          # refuses unauthorised / private / metadata targets
  → Spec parsing (parser.py)        # OpenAPI JSON/YAML, or manual list, or wordlist
  → Config (config.py)              # tokens from env, never hardcoded
  → Checks (checks/all_checks.py)   # API1–API10, async httpx, bounded proof
  → Findings (findings.py)          # typed model, severity, CWE/OWASP, evidence
  → Redaction (redaction.py)        # secrets/PII stripped before storage
  → Reporters (reporter.py)         # JSON / Markdown / HTML
```

## Key decisions

- **Safety gate first, always.** `check_scope()` runs before any network
  request. Fail closed: no `--authorized` + in-scope host, or no
  `--i-own-this-lab` for localhost, means exit 2 and zero traffic.
- **Two-account proof.** BOLA/BFLA need two different test accounts you own
  (env `API_SENTINEL_TOKEN_A` / `_TOKEN_B`). Identical tokens are rejected.
  Proof is bounded: `max_ids` defaults to 5, hard cap 20.
- **Pure helpers are unit-testable.** `is_bola_evidence()` and
  `jwt_findings()` take plain values, not a network client — see `tests/`.
  v0.2.0 adds `discovery.py`: `rate_limit_verdict()`,
  `extract_api_paths()`, `parse_robots_txt()` / `parse_sitemap_xml()`,
  `missing_headers()`, `server_disclosure()` and
  `sensitive_file_verdict()` — all pure, all covered in
  `tests/test_upgrade.py`. A finding is only raised on evidence, never
  on a guess (e.g. a 404-only rate-limit probe is "not testable").
- **A failed check never kills the run.** `run_all_checks()` catches per-check
  exceptions and records a `RUNNER-ERROR` info finding, so a partial result
  is honest about what was untested.
- **Evidence is redacted at the source.** `summarise_body()` drops sensitive
  keys and masks tokens/emails/card-like values before a finding is built.
- **Exit code as a CI gate.** 1 when a confirmed high/critical finding exists,
  0 otherwise, 2 for usage/safety refusal.

## Lab

`lab/app.py` is a small FastAPI app with one intentional flaw per OWASP
category, fake users Alice (id 1, owner) and Bob (id 2, attacker), and fake
bearer tokens `alice-token` / `bob-token`. It binds `127.0.0.1:8000` only.
`demo.sh` starts it, runs `--dry-run`, then a full scan, and writes the
sample reports into `examples/`.
