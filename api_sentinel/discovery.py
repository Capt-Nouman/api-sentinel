"""Unauthenticated discovery + evidence helpers (no tokens, no guessing).

What this module does:
- Crawl the target's own homepage, robots.txt and sitemap.xml (same host
  only, safe GETs) and pull out the site's *real* API paths — /api/...,
  /wp-json/... (WordPress REST), /graphql, openapi/swagger docs — instead
  of only guessing the built-in wordlist. A real site's real endpoints are
  what a real scan should test.
- Pure, unit-testable verdicts so a finding is only raised on evidence:
  rate-limit claims need an endpoint that actually exists (a 404-only
  probe proves nothing), security-header claims are per-URL with status,
  and sensitive-file claims need a content marker, not just HTTP 200
  (many sites return 200 + an HTML page for every unknown path).
"""
from __future__ import annotations

import re
from urllib.parse import urljoin, urlparse

SECURITY_HEADERS = ["content-security-policy", "strict-transport-security",
                    "x-frame-options", "x-content-type-options", "referrer-policy"]

# Paths worth a safe GET when probing for exposed sensitive files.
SENSITIVE_PATHS = ["/.env", "/.git/HEAD"]

_API_RE = re.compile(r"^/(api|wp-json|graphql|v\d+/|api/v\d+)", re.IGNORECASE)
_DOC_RE = re.compile(r"(openapi|swagger).*\.json$|\.yaml$|\.yml$", re.IGNORECASE)


def _same_host(url: str, base_host: str) -> bool:
    host = urlparse(url).hostname or ""
    return not host or host.lower() == base_host.lower()


def _clean_path(path: str) -> str | None:
    """Normalise a discovered path, or None if it is not an API path."""
    path = path.strip()
    if not path or path.startswith(("#", "javascript:", "mailto:", "tel:")):
        return None
    # Strip query/fragment for the path itself; keep it simple and safe.
    path = urlparse(path).path
    if not path.startswith("/"):
        return None
    if _API_RE.match(path) or _DOC_RE.search(path):
        return path
    return None


def extract_api_paths(html: str, base_host: str) -> list[str]:
    """Pull same-host API paths out of HTML (href/src/action attributes)."""
    found: set[str] = set()
    for attr in re.findall(r'''(?:href|src|action)\s*=\s*["']([^"']+)["']''', html, re.IGNORECASE):
        if attr.startswith(("http://", "https://")):
            if not _same_host(attr, base_host):
                continue  # external host — out of scope, never followed
            path = urlparse(attr).path
        else:
            path = attr
        cleaned = _clean_path(path)
        if cleaned:
            found.add(cleaned)
    return sorted(found)[:50]


def parse_robots_txt(text: str) -> list[str]:
    """API-ish paths from robots.txt Disallow/Allow lines + Sitemap URLs."""
    found: set[str] = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower()
        value = value.strip()
        if key in {"disallow", "allow"}:
            cleaned = _clean_path(value)
            if cleaned:
                found.add(cleaned)
        elif key == "sitemap" and value:
            path = urlparse(value).path
            cleaned = _clean_path(path)
            if cleaned:
                found.add(cleaned)
    return sorted(found)


def parse_sitemap_xml(text: str) -> list[str]:
    """API-ish paths from <loc> entries in a sitemap."""
    found: set[str] = set()
    for loc in re.findall(r"<loc>\s*([^<]+?)\s*</loc>", text, re.IGNORECASE):
        path = urlparse(loc.strip()).path
        cleaned = _clean_path(path)
        if cleaned:
            found.add(cleaned)
    return sorted(found)


def missing_headers(headers: dict) -> list[str]:
    lower = {str(k).lower(): v for k, v in headers.items()}
    return [h for h in SECURITY_HEADERS if h not in lower]


def server_disclosure(headers: dict) -> str:
    """Return a short disclosure string, or '' when nothing leaks."""
    lower = {str(k).lower(): str(v) for k, v in headers.items()}
    server = lower.get("server", "")
    powered = lower.get("x-powered-by", "")
    bits: list[str] = []
    # A bare product name is normal; a version number is the leak.
    if server and re.search(r"\d+\.\d+", server):
        bits.append(f"Server: {server}")
    if powered:
        bits.append(f"X-Powered-By: {powered}")
    return "; ".join(bits)


def rate_limit_verdict(statuses: list[int]) -> str:
    """'missing' | 'limited' | 'not_testable'.

    - 429 anywhere  -> the endpoint does rate-limit.
    - Any 200/201/401/403 and no 429 -> endpoint exists and did not limit.
    - Only 404/405/501/0 -> the endpoint does not exist here, so rate
      limiting cannot be judged at all. Claiming 'missing' on a 404-only
      probe is a false positive (this is what happened on uajk.edu.pk,
      where /api/auth/login is not a real endpoint).
    """
    if not statuses:
        return "not_testable"
    if 429 in statuses:
        return "limited"
    if any(s in (200, 201, 401, 403) for s in statuses):
        return "missing"
    return "not_testable"


def sensitive_file_verdict(path: str, status: int, body: str) -> bool:
    """True only with a content marker — HTTP 200 alone is not proof."""
    if status != 200 or not body:
        return False
    text = body.strip()
    # Many sites return 200 + their homepage HTML for unknown paths.
    if path == "/.env":
        if text.lower().startswith(("<!doctype", "<html")):
            return False
        markers = ("DB_", "PASSWORD", "SECRET", "API_KEY", "APP_KEY", "DATABASE_URL")
        return "=" in text and any(m in text for m in markers)
    if path == "/.git/HEAD":
        return text.startswith("ref: refs/")
    return False


async def crawl_endpoints(client, base: str) -> list[str]:
    """GET homepage + robots.txt + sitemap.xml (same host only).

    Returns deduplicated API paths found on the target's own pages.
    Never follows external links, never sends tokens, never POSTs.
    """
    from urllib.parse import urlparse as _up

    base_host = _up(base).hostname or ""
    found: set[str] = set()
    for rel, parser in (("/", extract_api_paths), ("/robots.txt", parse_robots_txt),
                        ("/sitemap.xml", parse_sitemap_xml)):
        try:
            r = await client.get(base.rstrip("/") + rel)
        except Exception:
            continue
        if r.status_code != 200:
            continue
        text = r.text or ""
        if rel == "/":
            found.update(extract_api_paths(text, base_host))
        elif rel == "/robots.txt":
            found.update(parse_robots_txt(text))
        else:
            found.update(parse_sitemap_xml(text))
    return sorted(found)
