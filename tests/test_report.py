import json

from api_sentinel.findings import Evidence, Finding, Severity
from api_sentinel.redaction import redact_text, summarise_body
from api_sentinel.reporter import summary_counts, to_html, to_json, to_markdown


def _finding(**kw):
    base = dict(check_id="API1-BOLA", owasp="API1:2023 BOLA", cwe="CWE-639",
                title="BOLA test", severity=Severity.CRITICAL,
                description="desc", remediation="fix it", fix_snippet="x = 1",
                endpoint="/api/users/{id}",
                evidence=Evidence(method="GET", url="http://x/api/users/1", status_code=200,
                                  response_summary='{"id": 1}'))
    base.update(kw)
    return Finding(**base)


def test_summary_counts():
    counts = summary_counts([_finding(), _finding(severity=Severity.LOW)])
    assert counts["total"] == 2 and counts["critical"] == 1 and counts["low"] == 1


def test_json_round_trip():
    data = json.loads(to_json([_finding()], "http://127.0.0.1:8000"))
    assert data["tool"] == "api-sentinel" and len(data["findings"]) == 1
    assert data["findings"][0]["cwe"] == "CWE-639"


def test_markdown_contains_mapping_and_fix():
    md = to_markdown([_finding()], "http://127.0.0.1:8000")
    assert "API1:2023" in md and "CWE-639" in md and "x = 1" in md


def test_html_escapes_and_contains_title():
    html = to_html([_finding(title="<script>alert(1)</script>")], "http://127.0.0.1:8000")
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_redaction_removes_tokens_and_emails():
    text = "Authorization: Bearer abc123XYZ and alice@example.com password= hunter2"
    redacted = redact_text(text)
    assert "abc123XYZ" not in redacted and "alice@example.com" not in redacted
    assert "hunter2" not in redacted


def test_summarise_body_redacts_password_field():
    out = summarise_body({"id": 1, "password": "secret123", "name": "Alice"})
    assert "secret123" not in out and "[REDACTED]" in out


def test_summarise_body_redacts_password_hash_field():
    # Regression: an exact-match key list silently missed "password_hash".
    out = summarise_body({"id": 1, "password_hash": "fake-hash-alice", "ssn": "000-00-0001"})
    assert "fake-hash-alice" not in out and "[REDACTED]" in out
