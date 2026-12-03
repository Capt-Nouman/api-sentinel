# Security Policy

## What this tool is
API Sentinel is a defensive auditing tool for APIs you own or are explicitly
authorised to test. It is not an attack tool: it refuses unauthorised targets,
caps proof samples at 5 IDs by default, never brute-forces credentials, never
exfiltrates bulk data, and never performs destructive actions.

## Reporting a vulnerability in this repo
If you find a security issue in API Sentinel itself (for example a bypass of
the scope gate, or a leak of a secret into a report), please email the
maintainer via the GitHub repository's contact / issue tracker with
"[SECURITY] api-sentinel" in the subject. Do **not** open a public issue with
exploit details. A fix and a test will be added before disclosure.

## The demo lab
`lab/` is deliberately vulnerable by design. It binds `127.0.0.1` only, uses
fake data, and must never be deployed or exposed to a network. Run it only
via `demo.sh`, on your own machine, for a few minutes at a time.
