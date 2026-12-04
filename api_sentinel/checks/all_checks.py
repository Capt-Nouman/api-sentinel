"""OWASP API Security Top 10 2023 — all ten checks.

Safety rules enforced here:
- Bounded proof only: at most ``cfg.max_ids`` object IDs (default 5).
- No destructive requests: no DELETE, no state-changing admin action
  beyond a harmless field on the tester's *own* lab account.
- Every finding carries redacted evidence, never raw secrets/PII.
- SSRF is checked only with a same-host canary URL, never a metadata IP.
"""
from __future__ import annotations

import asyncio
import json

import httpx

from ..config import SentinelConfig
from ..discovery import (SENSITIVE_PATHS, missing_headers, rate_limit_verdict,
                         sensitive_file_verdict, server_disclosure)
from ..findings import Evidence, Finding, Severity
from ..jwt_utils import jwt_findings
from ..parser import Endpoint
from ..redaction import redact_text, summarise_body

SENSITIVE_FIELDS = {"password", "password_hash", "ssn", "social_security",
                    "card_number", "secret", "api_key", "private_key", "cvv"}
SECURITY_HEADERS = ["content-security-policy", "strict-transport-security",
                    "x-frame-options", "x-content-type-options", "referrer-policy"]


# ---------------------------------------------------------------- pure helpers
def is_bola_evidence(status_a: int, status_b: int, body_a: object, body_b: object) -> bool:
    """True when B's request returned A's object.

    Pure and unit-testable: B must get 200 and a body that matches A's
    body (or contains A's identifier). A 403/404 from B is *not* a finding.
    """
    if status_a != 200 or status_b != 200:
        return False
    if body_a is None or body_b is None:
        return False
    if body_a == body_b:
        return True
    text_a, text_b = str(body_a), str(body_b)
    # B's body contains a marker that only belongs to A (e.g. A's id/name).
    if isinstance(body_a, dict):
        for key in ("id", "user_id", "owner_id", "name", "username", "email"):
            if key in body_a and str(body_a[key]) and str(body_a[key]) in text_b:
                return True
    return text_a == text_b


def fill_id(path: str, sample_id: str) -> str:
    for token in ("{id}", "{user_id}", "{userid}", "{order_id}", "{account_id}", "{object_id}"):
        path = path.replace(token, sample_id)
    return path


def _ev(method: str, url: str, status: int | None, body: object) -> Evidence:
    return Evidence(method=method, url=redact_text(url), status_code=status,
                    response_summary=summarise_body(body))


async def _get(client: httpx.AsyncClient, url: str, token: str = "") -> tuple[int, dict, object]:
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    try:
        r = await client.get(url, headers=headers)
        try:
            body: object = r.json()
        except ValueError:
            body = r.text
        return r.status_code, dict(r.headers), body
    except httpx.HTTPError as exc:
        return 0, {}, {"error": str(exc)}


async def _post(client: httpx.AsyncClient, url: str, token: str, payload: dict) -> tuple[int, dict, object]:
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    try:
        r = await client.post(url, headers=headers, json=payload)
        try:
            body: object = r.json()
        except ValueError:
            body = r.text
        return r.status_code, dict(r.headers), body
    except httpx.HTTPError as exc:
        return 0, {}, {"error": str(exc)}


def _id_endpoints(endpoints: list[Endpoint]) -> list[Endpoint]:
    return [e for e in endpoints if e.method == "GET" and e.has_id_param]


# ---------------------------------------------------------------- API1 BOLA
async def check_api1_bola(client, base, endpoints, cfg) -> list[Finding]:
    out: list[Finding] = []
    if not cfg.token_a or not cfg.token_b:
        return out
    for ep in _id_endpoints(endpoints)[: cfg.max_ids]:
        url_a = base.rstrip("/") + fill_id(ep.path, "1")
        status_a, _, body_a = await _get(client, url_a, cfg.token_a)
        if status_a != 200:
            continue
        status_b, _, body_b = await _get(client, url_a, cfg.token_b)
        if is_bola_evidence(status_a, status_b, body_a, body_b):
            out.append(Finding(
                check_id="API1-BOLA", owasp="API1:2023 Broken Object Level Authorization",
                cwe="CWE-639", title=f"BOLA: Account B can read Account A's object at {ep.path}",
                severity=Severity.CRITICAL,
                description="Account B (a different, low-privilege test account) received "
                            "Account A's object with HTTP 200 and the same body. Object IDs "
                            "are not checked against the caller — any authenticated user can "
                            "enumerate other users' records.",
                remediation="Enforce object-level authorisation on every endpoint: load the "
                            "object, then check object.owner_id == caller.id before returning "
                            "it; return 403/404 otherwise. Never rely on unguessable IDs.",
                fix_snippet="if obj.owner_id != current_user.id:\n    raise HTTPException(403, 'Forbidden')",
                endpoint=ep.path, evidence=_ev("GET", url_a, status_b, body_b)))
    return out


# ---------------------------------------------------------------- API2 Broken Auth
async def check_api2_broken_auth(client, base, endpoints, cfg) -> list[Finding]:
    out: list[Finding] = []
    for token, label in ((cfg.token_a, "Account A"), ((cfg.token_b, "Account B"))):
        if not token:
            continue
        for issue in jwt_findings(token):
            if issue == "not-a-jwt":
                continue
            sev = Severity.CRITICAL if issue in {"alg-none", "missing-signature"} else Severity.HIGH
            out.append(Finding(
                check_id="API2-AUTH", owasp="API2:2023 Broken Authentication", cwe="CWE-347",
                title=f"JWT weakness ({issue}) in {label} token", severity=sev,
                description=f"The token supplied for {label} has JWT issue '{issue}'. "
                            "An 'alg: none' or unsigned token must never be accepted; "
                            "expired tokens must be rejected.",
                remediation="Verify signature + alg allowlist (RS256/HS256 only, never 'none'), "
                            "validate exp/iss/aud, use short lifetimes + refresh rotation.",
                fix_snippet="jwt.decode(t, key, algorithms=['RS256'], audience='api', issuer='my-api')",
                endpoint="/api/auth/me", confirmed=(issue in {"alg-none", "missing-signature"}),
                evidence=Evidence(method="STATIC", url="(token inspected locally, not sent)")))
    # Unauthenticated probe on a protected-looking endpoint.
    candidates = [e for e in endpoints if e.method == "GET" and e.requires_auth][:2]
    for ep in candidates:
        url = base.rstrip("/") + fill_id(ep.path, "1")
        status, _, body = await _get(client, url, token="")
        if status == 200:
            out.append(Finding(
                check_id="API2-AUTH", owasp="API2:2023 Broken Authentication", cwe="CWE-862",
                title=f"Protected endpoint {ep.path} returns 200 without a token",
                severity=Severity.HIGH,
                description="The endpoint answered an unauthenticated request with data. "
                            "Authentication is missing or not enforced on this route.",
                remediation="Require authentication on every route by default; allowlist only "
                            "genuinely public routes (health, docs) explicitly.",
                fix_snippet="@app.get('/api/users/{id}', dependencies=[Depends(require_auth)])",
                endpoint=ep.path, evidence=_ev("GET", url, status, body)))
    return out


# ---------------------------------------------------------------- API3 BOPLA / Mass assignment
async def check_api3_bopla(client, base, endpoints, cfg) -> list[Finding]:
    out: list[Finding] = []
    profile_eps = [e for e in endpoints if "profile" in e.path or "me" in e.path]
    targets = profile_eps or [e for e in _id_endpoints(endpoints)[:1]]
    for ep in targets:
        url = base.rstrip("/") + fill_id(ep.path, "1")
        status, _, body = await _get(client, url, cfg.token_a)
        if status == 200 and isinstance(body, dict):
            leaked = sorted(set(body) & SENSITIVE_FIELDS)
            if leaked:
                out.append(Finding(
                    check_id="API3-BOPLA", owasp="API3:2023 Broken Object Property Level Authorization",
                    cwe="CWE-213",
                    title=f"Excessive data exposure at {ep.path}: {', '.join(leaked)}",
                    severity=Severity.HIGH,
                    description=f"The response includes sensitive fields ({', '.join(leaked)}) "
                                "that the caller does not need. Excessive data exposure lets an "
                                "attacker harvest credentials and identifiers.",
                    remediation="Return a response DTO with only the fields the client needs; "
                                "never serialise the full DB model.",
                    fix_snippet="return UserPublic(id=u.id, name=u.name)  # never return u.password_hash",
                    endpoint=ep.path, evidence=_ev("GET", url, status, body)))
    # Mass assignment: try to set a privileged field on the caller's OWN object.
    # Prefer user endpoints (orders etc. usually have no update route); try up
    # to two id-endpoints, bounded, and stop at the first that accepts the field.
    id_eps = sorted(_id_endpoints(endpoints), key=lambda e: ("user" not in e.path))
    for ep in id_eps[:2]:
        url = base.rstrip("/") + fill_id(ep.path, "2")  # B's own object
        status, _, body = await _post(client, url, cfg.token_b, {"role": "admin", "isAdmin": True})
        # Lab quirk: the lab accepts POST to /api/users/{id} for updates.
        if status == 200 and isinstance(body, dict) and str(body).lower().find("admin") >= 0:
            out.append(Finding(
                check_id="API3-MASS-ASSIGN", owasp="API3:2023 Broken Object Property Level Authorization",
                cwe="CWE-915",
                title=f"Mass assignment at {ep.path}: privileged field accepted",
                severity=Severity.HIGH,
                description="The API accepted 'role'/'isAdmin' in a request body and reflected "
                            "an admin value. Clients can escalate their own privilege.",
                remediation="Allowlist writable fields per endpoint (e.g. Pydantic model with "
                            "only name/email); ignore or reject unknown fields.",
                fix_snippet="class UserUpdate(BaseModel):\n    name: str | None = None  # no role/isAdmin here",
                endpoint=ep.path, evidence=_ev("POST", url, status, body)))
            break  # one proven mass-assignment endpoint is enough evidence
    return out


# ---------------------------------------------------------------- API4 Resource consumption
async def check_api4_rate_limit(client, base, endpoints, cfg) -> list[Finding]:
    url = base.rstrip("/") + "/api/auth/login"
    statuses: list[int] = []
    for _ in range(8):  # bounded probe, 8 requests only
        status, _, _ = await _post(client, url, "", {"username": "no-such-user", "password": "wrong"})
        statuses.append(status)
        await asyncio.sleep(0.05)
    verdict = rate_limit_verdict(statuses)
    if verdict == "limited":
        return []  # 429 seen — the endpoint does rate-limit; nothing to report
    if verdict == "not_testable":
        # The login endpoint does not exist here (404/405-only). Claiming
        # 'no rate limiting' on a missing endpoint is a false positive.
        return [Finding(
            check_id="API4-RATE-LIMIT", owasp="API4:2023 Unrestricted Resource Consumption",
            cwe="CWE-400", title="Login endpoint not found — rate limiting not testable",
            severity=Severity.INFO, confirmed=False,
            description=f"/api/auth/login answered {statuses} — the endpoint does not "
                        "exist on this target, so no rate-limit verdict is possible. "
                        "Give the real login path (spec or --endpoints) to test it.",
            remediation="Re-run with the target's real login endpoint, e.g. via an "
                        "OpenAPI spec (--spec) or --endpoints file.",
            fix_snippet="# --spec openapi.json  (lists the real login path)",
            endpoint="/api/auth/login",
            evidence=Evidence(method="POST", url=url, status_code=statuses[-1] if statuses else None,
                              response_summary=f"8 attempts, statuses={statuses}"))]
    # verdict == "missing": endpoint exists (401/200/403) and never said 429.
    return [Finding(
        check_id="API4-RATE-LIMIT", owasp="API4:2023 Unrestricted Resource Consumption",
        cwe="CWE-400", title="No rate limiting observed on /api/auth/login (8 requests, no 429)",
        severity=Severity.MEDIUM,
        description=f"Eight rapid failed login attempts were answered ({statuses}) with "
                    "no 429 response. The login endpoint exists and did not rate-limit. "
                    "Without rate limiting, login and expensive endpoints can be abused "
                    "for credential guessing and resource exhaustion.",
        remediation="Rate-limit auth + expensive endpoints (e.g. 5/min/IP + account lockout "
                    "with backoff); cap page sizes and payload sizes.",
        fix_snippet="@limiter.limit('5/minute')\n@app.post('/api/auth/login')",
        endpoint="/api/auth/login", confirmed=True,
        evidence=Evidence(method="POST", url=url, status_code=statuses[-1] if statuses else None,
                          response_summary=f"8 attempts, statuses={statuses}"))]


# ---------------------------------------------------------------- API5 BFLA
async def check_api5_bfla(client, base, endpoints, cfg) -> list[Finding]:
    out: list[Finding] = []
    admin_eps = [e for e in endpoints if "admin" in e.path.lower()]
    if not admin_eps:
        admin_eps = [Endpoint(method="GET", path="/api/admin/users")]
    for ep in admin_eps[:2]:
        url = base.rstrip("/") + ep.path
        status, _, body = await _get(client, url, cfg.token_b)
        if status == 200:
            out.append(Finding(
                check_id="API5-BFLA", owasp="API5:2023 Broken Function Level Authorization",
                cwe="CWE-285",
                title=f"BFLA: non-admin Account B can call admin endpoint {ep.path}",
                severity=Severity.HIGH,
                description="A low-privilege account received HTTP 200 from an admin-only "
                            "endpoint. Function-level authorisation is not enforced.",
                remediation="Check role on every admin function server-side (middleware/decorator), "
                            "not just by hiding the button in the UI.",
                fix_snippet="@app.get('/api/admin/users', dependencies=[Depends(require_admin)])",
                endpoint=ep.path, evidence=_ev("GET", url, status, body)))
    return out


# ---------------------------------------------------------------- API6 Business flows
async def check_api6_business_flow(client, base, endpoints, cfg) -> list[Finding]:
    out: list[Finding] = []
    url = base.rstrip("/") + "/api/orders"
    status, _, body = await _post(client, url, cfg.token_a, {"item": "lab-item", "quantity": -1, "price": 0})
    if status in (200, 201) and isinstance(body, dict):
        out.append(Finding(
            check_id="API6-FLOW", owasp="API6:2023 Unrestricted Access to Sensitive Business Flows",
            cwe="CWE-840",
            title="Business flow accepts negative quantity / zero price on /api/orders",
            severity=Severity.MEDIUM,
            description="An order with quantity=-1 and price=0 was accepted. Sensitive flows "
                        "(purchase, coupon, booking) need server-side business rules, not "
                        "just client-side validation.",
            remediation="Validate quantity > 0 and price from the server catalogue on the "
                        "server; make coupons single-use and idempotent.",
            fix_snippet="if quantity <= 0 or price != catalogue_price(item):\n    raise HTTPException(400)",
            endpoint="/api/orders", evidence=_ev("POST", url, status, body)))
    # Coupon double-redeem (same code twice, bounded).
    curl = base.rstrip("/") + "/api/coupon/redeem"
    s1, _, b1 = await _post(client, curl, cfg.token_a, {"code": "WELCOME10"})
    s2, _, b2 = await _post(client, curl, cfg.token_a, {"code": "WELCOME10"})
    if s1 in (200, 201) and s2 in (200, 201):
        out.append(Finding(
            check_id="API6-FLOW", owasp="API6:2023 Unrestricted Access to Sensitive Business Flows",
            cwe="CWE-840",
            title="Coupon WELCOME10 redeemed twice — no single-use enforcement",
            severity=Severity.MEDIUM,
            description="The same coupon code succeeded twice in a row. A single-use "
                        "business flow is being abused.",
            remediation="Mark coupons used atomically (DB transaction / unique constraint) "
                        "and return an error on the second redeem.",
            fix_snippet="UPDATE coupons SET used_by=%s WHERE code=%s AND used_by IS NULL",
            endpoint="/api/coupon/redeem", evidence=_ev("POST", curl, s2, b2)))
    return out


# ---------------------------------------------------------------- API7 SSRF (safe canary only)
async def check_api7_ssrf(client, base, endpoints, cfg) -> list[Finding]:
    fetch_eps = [e for e in endpoints if "fetch" in e.path or "url" in e.path.lower() or "webhook" in e.path]
    if not fetch_eps:
        return [Finding(
            check_id="API7-SSRF", owasp="API7:2023 Server Side Request Forgery", cwe="CWE-918",
            title="No URL-taking endpoint found — SSRF surface not observed",
            severity=Severity.INFO, confirmed=False,
            description="No endpoint in the spec accepts a URL parameter, so no SSRF probe "
                        "was sent. Re-check if the API gains a fetch/webhook/preview feature.",
            remediation="If a URL-fetch feature is added, allowlist schemes/hosts, block "
                        "private/link-local/metadata IPs, and validate redirects.",
            fix_snippet="if ipaddress.ip_address(host).is_private: raise HTTPException(400)",
            endpoint="(spec-wide)")]
    for ep in fetch_eps[:1]:
        canary = base.rstrip("/") + "/api/health"  # same-host canary only — never metadata
        url = base.rstrip("/") + ep.path + f"?url={canary}"
        status, _, body = await _get(client, url, cfg.token_a)
        if status == 200 and isinstance(body, (dict, str)) and "ok" in str(body).lower():
            return [Finding(
                check_id="API7-SSRF", owasp="API7:2023 Server Side Request Forgery", cwe="CWE-918",
                title=f"SSRF: {ep.path} fetched a server-side URL (same-host canary)",
                severity=Severity.HIGH,
                description="The endpoint fetched the canary URL supplied in a parameter. "
                        "If the URL is not allowlisted, an attacker can make the server "
                        "request internal services or cloud metadata.",
                remediation="Allowlist hosts/schemes, resolve + block private IPs, disable "
                        "redirects to internal hosts, and never pass user input to a fetcher raw.",
                fix_snippet="ALLOWED_HOSTS={'example.com'}\nif host not in ALLOWED_HOSTS: raise HTTPException(400)",
                endpoint=ep.path, evidence=_ev("GET", url, status, body))]
    return []


# ---------------------------------------------------------------- API8 Misconfiguration
async def check_api8_misconfig(client, base, endpoints, cfg) -> list[Finding]:
    out: list[Finding] = []
    # Plain HTTP on a non-localhost target: credentials/tokens in cleartext.
    # (Hosts without a dot, e.g. the "test" host in unit tests, are not real targets.)
    _host = base.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
    if base.startswith("http://") and "." in _host and _host not in {"127.0.0.1", "localhost"}:
        out.append(Finding(
            check_id="API8-PLAIN-HTTP", owasp="API8:2023 Security Misconfiguration",
            cwe="CWE-319",
            title="API served over plain HTTP (no TLS)",
            severity=Severity.MEDIUM,
            description="The target is http, not https. Tokens and data travel in "
                        "cleartext on the network.",
            remediation="Serve everything over HTTPS with HSTS; redirect http to https.",
            fix_snippet="# redirect http:// -> https:// and set Strict-Transport-Security",
            endpoint="/", evidence=Evidence(method="GET", url=base)))
    # Check headers on the homepage AND the health endpoint — a real site
    # often sets headers on one and not the other; report each URL's
    # evidence (status + which headers are missing) separately.
    for path in ("/", "/api/health"):
        url = base.rstrip("/") + path
        status, headers, body = await _get(client, url, cfg.token_a)
        if status == 0:
            continue  # unreachable — no evidence, no finding
        lower = {k.lower(): v for k, v in headers.items()}
        missing = missing_headers(headers)
        if missing and status == 200:
            out.append(Finding(
                check_id="API8-MISCONFIG", owasp="API8:2023 Security Misconfiguration", cwe="CWE-693",
                title=f"Missing security headers on {path}: {', '.join(missing)}",
                severity=Severity.LOW,
                description=f"HTTP {status} from {path} is missing {', '.join(missing)}. "
                            "Missing headers make clickjacking, MIME-sniffing and "
                            "downgrade attacks easier.",
                remediation="Set CSP, HSTS, X-Frame-Options, X-Content-Type-Options and "
                            "Referrer-Policy on every response (framework middleware).",
                fix_snippet="app.add_middleware(SecurityHeadersMiddleware)",
                endpoint=path, evidence=_ev("GET", url, status, body)))
        # CORS must be probed WITH an Origin header — without one, servers
        # simply do not send Access-Control-Allow-Origin, so a plain GET
        # can never prove (or disprove) a wildcard CORS policy.
        try:
            r_origin = await client.get(url, headers={"Origin": "https://evil.example.com"})
            acao = str(r_origin.headers.get("access-control-allow-origin", "")).strip()
        except httpx.HTTPError:
            acao = ""
        if acao in ("*", "https://evil.example.com"):
            out.append(Finding(
                check_id="API8-CORS", owasp="API8:2023 Security Misconfiguration", cwe="CWE-942",
                title=f"CORS allows any origin ({acao}) on {path}",
                severity=Severity.MEDIUM,
                description="The server answered a request from an untrusted Origin "
                            f"({acao}). Combined with credentialed requests, any site "
                            "can call the API as the victim.",
                remediation="Allowlist exact origins; never use '*' with allow-credentials.",
                fix_snippet="allow_origins=['https://app.example.com']  # never '*'",
                endpoint=path, evidence=_ev("GET", url, status, body)))
        disclosure = server_disclosure(headers)
        if disclosure and status == 200:
            out.append(Finding(
                check_id="API8-SERVER-DISCLOSURE", owasp="API8:2023 Security Misconfiguration",
                cwe="CWE-200",
                title=f"Server version disclosed on {path}: {disclosure}",
                severity=Severity.LOW,
                description="Response headers reveal the server/software version. That "
                            "lets an attacker pick version-specific exploits.",
                remediation="Strip version numbers from Server / X-Powered-By headers "
                            "(reverse proxy or framework setting).",
                fix_snippet="# server_tokens off;  # nginx  |  server: hide version",
                endpoint=path, evidence=_ev("GET", url, status, body)))
        # Cookie flags, only when the response actually sets a cookie.
        cookie = lower.get("set-cookie", "")
        if cookie:
            flags = cookie.lower()
            weak: list[str] = []
            if base.startswith("https://") and "secure" not in flags:
                weak.append("Secure")
            if "httponly" not in flags:
                weak.append("HttpOnly")
            if "samesite" not in flags:
                weak.append("SameSite")
            if weak:
                out.append(Finding(
                    check_id="API8-COOKIE", owasp="API8:2023 Security Misconfiguration",
                    cwe="CWE-614",
                    title=f"Session cookie on {path} is missing flags: {', '.join(weak)}",
                    severity=Severity.LOW,
                    description="A Set-Cookie response is missing "
                                f"{', '.join(weak)}. Without them, cookies are easier to "
                                "steal (XSS) or misuse (CSRF).",
                    remediation="Set cookies with Secure + HttpOnly + SameSite=Lax (or Strict).",
                    fix_snippet="response.set_cookie(..., secure=True, httponly=True, samesite='lax')",
                    endpoint=path,
                    evidence=Evidence(method="GET", url=redact_text(url), status_code=status,
                                      response_summary="Set-Cookie present [REDACTED-COOKIE]")))
    # Exposed sensitive files — only with a content marker (see discovery).
    for path in SENSITIVE_PATHS:
        url = base.rstrip("/") + path
        status, headers, body = await _get(client, url, cfg.token_a)
        body_text = body if isinstance(body, str) else ""
        if sensitive_file_verdict(path, status, body_text):
            out.append(Finding(
                check_id="API8-SENSITIVE-FILE", owasp="API8:2023 Security Misconfiguration",
                cwe="CWE-200" if path == "/.git/HEAD" else "CWE-798",
                title=f"Sensitive file publicly readable: {path}",
                severity=Severity.HIGH,
                description=f"{path} returned HTTP 200 with real content (not an error "
                            "page). It can leak source history or secrets.",
                remediation=f"Block {path} at the web server / in deployment; never ship "
                            ".env or .git to production.",
                fix_snippet="# nginx: location ~ /\\.(env|git) { deny all; }",
                endpoint=path,
                evidence=Evidence(method="GET", url=url, status_code=status,
                                  response_summary="HTTP 200 with sensitive content marker (values redacted)")))
    # Verbose error
    err_url = base.rstrip("/") + "/api/error"
    status_e, _, body_e = await _get(client, err_url, cfg.token_a)
    if status_e in (200, 500) and "traceback" in str(body_e).lower():
        out.append(Finding(
            check_id="API8-VERBOSE-ERROR", owasp="API8:2023 Security Misconfiguration",
            cwe="CWE-209",
            title="Verbose error leaks a stack trace at /api/error",
            severity=Severity.LOW,
            description="An error response contains a stack trace, revealing internals "
                        "(paths, libraries, versions) to an attacker.",
            remediation="Return a generic error id in production; log the trace server-side only.",
            fix_snippet="return JSONResponse({'error': 'internal_error', 'id': rid}, 500)",
            endpoint="/api/error", evidence=_ev("GET", err_url, status_e, body_e)))
    return out


# ---------------------------------------------------------------- API9 Inventory
async def check_api9_inventory(client, base, endpoints, cfg) -> list[Finding]:
    out: list[Finding] = []
    for path in ("/api/v0/users", "/api/v1/users", "/api/docs", "/api/openapi.json"):
        url = base.rstrip("/") + path
        status, _, body = await _get(client, url, cfg.token_a)
        if status == 200 and path.startswith("/api/v0"):
            out.append(Finding(
                check_id="API9-INVENTORY", owasp="API9:2023 Improper Inventory Management",
                cwe="CWE-200",
                title="Deprecated API version /api/v0 is still live",
                severity=Severity.MEDIUM,
                description="A deprecated version still answers requests. Old versions keep "
                            "old, weaker auth and validation rules alive.",
                remediation="Sunset deprecated versions with a published date; return 410 Gone "
                            "after the sunset date and inventory every route in the spec.",
                fix_snippet="# return 410 for /api/v0/* after 2026-06-01",
                endpoint=path, evidence=_ev("GET", url, status, body)))
        if status == 200 and path in ("/api/docs", "/api/openapi.json"):
            out.append(Finding(
                check_id="API9-INVENTORY", owasp="API9:2023 Improper Inventory Management",
                cwe="CWE-200",
                title=f"API documentation/spec is publicly exposed at {path}",
                severity=Severity.INFO, confirmed=False,
                description="Interactive docs / the full spec are reachable without auth. "
                        "Useful for developers, but it also hands an attacker the full "
                        "attack surface. Restrict it in production or behind auth.",
                remediation="Serve docs only in staging, or behind authentication in production.",
                fix_snippet="# docs_url=None in production",
                endpoint=path, evidence=_ev("GET", url, status, body)))
    return out


# ---------------------------------------------------------------- API10 Unsafe consumption
async def check_api10_unsafe_consumption(client, base, endpoints, cfg) -> list[Finding]:
    url = base.rstrip("/") + "/api/external"
    status, _, body = await _get(client, url, cfg.token_a)
    if status == 200 and "<script" in str(body).lower():
        return [Finding(
            check_id="API10-UNSAFE-CONSUMPTION",
            owasp="API10:2023 Unsafe Consumption of APIs", cwe="CWE-829",
            title="Third-party data is reflected unvalidated at /api/external",
            severity=Severity.MEDIUM,
            description="Data from an external service is returned raw, including a "
                        "<script> payload. Trusting third-party data without validation "
                        "can lead to stored XSS and data-integrity issues downstream.",
            remediation="Validate/sanitise third-party responses against a schema, escape "
                        "on output, and fail closed when the upstream data is malformed.",
            fix_snippet="data = ExternalSchema.model_validate(raw)  # reject unknown fields",
            endpoint="/api/external", evidence=_ev("GET", url, status, body))]
    return []


ALL_CHECKS = [
    ("API1", check_api1_bola), ("API2", check_api2_broken_auth),
    ("API3", check_api3_bopla), ("API4", check_api4_rate_limit),
    ("API5", check_api5_bfla), ("API6", check_api6_business_flow),
    ("API7", check_api7_ssrf), ("API8", check_api8_misconfig),
    ("API9", check_api9_inventory), ("API10", check_api10_unsafe_consumption),
]

CHECK_NAMES = {
    "API1": "API1 BOLA — Broken Object Level Authorization",
    "API2": "API2 Broken Authentication",
    "API3": "API3 BOPLA / Mass Assignment",
    "API4": "API4 Unrestricted Resource Consumption",
    "API5": "API5 BFLA — Broken Function Level Authorization",
    "API6": "API6 Sensitive Business Flows",
    "API7": "API7 SSRF",
    "API8": "API8 Security Misconfiguration",
    "API9": "API9 Improper Inventory Management",
    "API10": "API10 Unsafe Consumption of APIs",
}


async def run_all_checks(client, base, endpoints, cfg) -> list[Finding]:
    findings: list[Finding] = []
    for _name, fn in ALL_CHECKS:
        try:
            findings.extend(await fn(client, base, endpoints, cfg))
        except Exception as exc:  # a failed check must not kill the whole run
            findings.append(Finding(
                check_id="RUNNER-ERROR", owasp="—", cwe="—",
                title=f"Check {_name} errored: {exc}", severity=Severity.INFO,
                description="The check could not complete; treat its area as untested, not clean.",
                remediation="Re-run with --verbose and check connectivity/scope.",
                endpoint="", confirmed=False))
    return findings
