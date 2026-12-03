# Contributing to API Sentinel

Thanks for helping. The rules are short, because the tool's job is trust.

1. **Authorized testing only.** Never add a check that scans a target without
   the scope gate, brute-forces credentials, exfiltrates bulk data, or performs
   destructive actions. New checks must be bounded and non-destructive.
2. **Evidence, not claims.** A check records a finding only with a real
   request/response pair. Unproven suspicions are `confirmed=false`, `info`.
3. **Redact everything.** Tokens, passwords, emails and card-like values must
   never reach a report. Add a regression test in `tests/test_report.py` if
   you touch evidence handling.
4. **Tests first.** `python -m pytest -q` must pass. Add a test for every new
   check (pure logic + a mocked/lab case).
5. **Keep it original.** Do not copy code from other scanners. Write the check
   from the OWASP description and your own lab observation.
6. Run the demo before opening a PR: `bash demo.sh` and check
   `examples/sample-report.md` still reads like a client-ready report.
