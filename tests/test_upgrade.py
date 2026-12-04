"""v0.2.0 upgrade: evidence-checked rate limiting, expanded API8,
and homepage/robots/sitemap discovery of real API paths."""
import httpx
import pytest

from api_sentinel.checks.all_checks import check_api4_rate_limit, check_api8_misconfig
from api_sentinel.config import SentinelConfig
from api_sentinel.discovery import (extract_api_paths, missing_headers,
                                    parse_robots_txt, parse_sitemap_xml,
                                    rate_limit_verdict,
                                    sensitive_file_verdict,
                                    server_disclosure)
from lab.app import app as lab_app


# ---- rate-limit verdict: a 404-only probe proves nothing ------------------
def test_rate_limit_missing_when_endpoint_exists():
    assert rate_limit_verdict([401, 401, 401, 401, 401, 401, 401, 401]) == "missing"
    assert rate_limit_verdict([200, 200]) == "missing"


def test_rate_limit_not_testable_when_endpoint_missing():
    # The uajk.edu.pk case: /api/auth/login answered 404 only.
    assert rate_limit_verdict([404] * 8) == "not_testable"
    assert rate_limit_verdict([404, 405, 404]) == "not_testable"
    assert rate_limit_verdict([]) == "not_testable"


def test_rate_limit_limited_when_429_seen():
    assert rate_limit_verdict([401, 401, 429]) == "limited"


@pytest.mark.asyncio
async def test_api4_reports_not_testable_on_404_login():
    # A target with no login endpoint must NOT get a "no rate limiting" finding.
    async def handler(request):
        return httpx.Response(404, json={"detail": "Not found"})

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        findings = await check_api4_rate_limit(client, "http://test", [], SentinelConfig())
    assert len(findings) == 1
    assert findings[0].severity.value == "info"
    assert "not testable" in findings[0].title
    assert findings[0].confirmed is False


@pytest.mark.asyncio
async def test_api4_reports_missing_on_real_401_login():
    async def handler(request):
        return httpx.Response(401, json={"detail": "Invalid credentials"})

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        findings = await check_api4_rate_limit(client, "http://test", [], SentinelConfig())
    assert len(findings) == 1
    assert findings[0].severity.value == "medium"
    assert findings[0].confirmed is True
    assert "401" in findings[0].description


# ---- discovery: real paths from the target's own pages --------------------
def test_extract_api_paths_same_host_only():
    html = """
    <a href="/api/users">users</a>
    <a href="https://uajk.edu.pk/wp-json/wp/v2/posts">posts</a>
    <a href="https://evil.example.com/api/users">evil</a>
    <a href="/about">about</a>
    <img src="/api/logo.png">
    <a href="/api/openapi.json">spec</a>
    """
    paths = extract_api_paths(html, "uajk.edu.pk")
    assert "/api/users" in paths
    assert "/wp-json/wp/v2/posts" in paths
    assert "/api/openapi.json" in paths
    assert "/about" not in paths
    assert not any("evil" in p for p in paths)


def test_parse_robots_txt():
    text = "User-agent: *\nDisallow: /api/admin/\nDisallow: /private\nSitemap: https://example.com/sitemap.xml\n"
    paths = parse_robots_txt(text)
    assert "/api/admin/" in paths
    assert "/private" not in paths


def test_parse_sitemap_xml():
    text = ("<urlset><url><loc>https://example.com/api/users</loc></url>"
            "<url><loc>https://example.com/about</loc></url></urlset>")
    assert parse_sitemap_xml(text) == ["/api/users"]


# ---- API8 evidence helpers -------------------------------------------------
def test_missing_headers_lists_only_absent():
    headers = {"Content-Security-Policy": "default-src 'self'", "Server": "nginx"}
    missing = missing_headers(headers)
    assert "content-security-policy" not in missing
    assert "strict-transport-security" in missing
    assert len(missing) == 4


def test_server_disclosure_needs_version():
    assert server_disclosure({"Server": "nginx"}) == ""
    assert "1.18" in server_disclosure({"Server": "nginx/1.18.0"})
    assert server_disclosure({"X-Powered-By": "PHP/8.1.0"}) != ""


def test_sensitive_file_verdict_needs_marker():
    assert sensitive_file_verdict("/.env", 200, "DB_PASSWORD=hunter2\nAPP_KEY=x") is True
    # 200 + homepage HTML for an unknown path is NOT proof.
    assert sensitive_file_verdict("/.env", 200, "<!doctype html><html>home</html>") is False
    assert sensitive_file_verdict("/.env", 404, "DB_PASSWORD=x") is False
    assert sensitive_file_verdict("/.git/HEAD", 200, "ref: refs/heads/main\n") is True
    assert sensitive_file_verdict("/.git/HEAD", 200, "<html>not found</html>") is False


@pytest.mark.asyncio
async def test_api8_reports_headers_per_url_and_server_version():
    # Lab: no security headers, CORS * (when probed with an Origin header),
    # verbose error. (ASGI transport sets no Server header, so no
    # server-disclosure finding is expected here.)
    transport = httpx.ASGITransport(app=lab_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        findings = await check_api8_misconfig(client, "http://test", [], SentinelConfig())
    ids = {f.check_id for f in findings}
    assert "API8-MISCONFIG" in ids
    assert "API8-CORS" in ids
    assert "API8-VERBOSE-ERROR" in ids
    # Header findings carry the URL they were measured on, with a status.
    header_finding = next(f for f in findings if f.check_id == "API8-MISCONFIG")
    assert header_finding.evidence.status_code == 200
    assert header_finding.endpoint in ("/", "/api/health")
