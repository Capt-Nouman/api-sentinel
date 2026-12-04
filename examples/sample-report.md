# API Sentinel — API Security Assessment Report

**Target:** `http://127.0.0.1:8000`  
**Generated:** 2026-12-04T06:11:35.047555+00:00 UTC  
**Tool:** api-sentinel v0.1.0 (OWASP API Security Top 10 2023)

## Summary

Total findings: **17** — critical: 2 · high: 4 · medium: 7 · low: 2 · info: 2 — Confirmed: **15**

> Authorized testing only. Evidence is redacted (tokens, passwords, emails and card-like values are replaced with `[REDACTED]`). Items marked *unconfirmed* need manual verification.

## Findings

### 1. [CRITICAL] BOLA: Account B can read Account A's object at /api/orders/{id}

- **Check:** API1-BOLA — API1:2023 Broken Object Level Authorization
- **CWE:** CWE-639 · **Endpoint:** `/api/orders/{id}` · **Confirmed:** yes

Account B (a different, low-privilege test account) received Account A's object with HTTP 200 and the same body. Object IDs are not checked against the caller — any authenticated user can enumerate other users' records.

**Remediation:** Enforce object-level authorisation on every endpoint: load the object, then check object.owner_id == caller.id before returning it; return 403/404 otherwise. Never rely on unguessable IDs.

**Fix (illustrative):**

```python
if obj.owner_id != current_user.id:
    raise HTTPException(403, 'Forbidden')
```

**Evidence:** `GET http://127.0.0.1:8000/api/orders/1` → HTTP 200

> {"id": 1, "owner_id": 1, "item": "lab-item", "quantity": 1, "price": 10}

---

### 2. [CRITICAL] BOLA: Account B can read Account A's object at /api/users/{id}

- **Check:** API1-BOLA — API1:2023 Broken Object Level Authorization
- **CWE:** CWE-639 · **Endpoint:** `/api/users/{id}` · **Confirmed:** yes

Account B (a different, low-privilege test account) received Account A's object with HTTP 200 and the same body. Object IDs are not checked against the caller — any authenticated user can enumerate other users' records.

**Remediation:** Enforce object-level authorisation on every endpoint: load the object, then check object.owner_id == caller.id before returning it; return 403/404 otherwise. Never rely on unguessable IDs.

**Fix (illustrative):**

```python
if obj.owner_id != current_user.id:
    raise HTTPException(403, 'Forbidden')
```

**Evidence:** `GET http://127.0.0.1:8000/api/users/1` → HTTP 200

> {"id": 1, "name": "Alice Owner", "username": "alice", "email": "[REDACTED-EMAIL]", "role": "user", "password_hash": "[REDACTED]", "ssn": "[REDACTED]"}

---

### 3. [HIGH] Excessive data exposure at /api/profile: password_hash, ssn

- **Check:** API3-BOPLA — API3:2023 Broken Object Property Level Authorization
- **CWE:** CWE-213 · **Endpoint:** `/api/profile` · **Confirmed:** yes

The response includes sensitive fields (password_hash, ssn) that the caller does not need. Excessive data exposure lets an attacker harvest credentials and identifiers.

**Remediation:** Return a response DTO with only the fields the client needs; never serialise the full DB model.

**Fix (illustrative):**

```python
return UserPublic(id=u.id, name=u.name)  # never return u.password_hash
```

**Evidence:** `GET http://127.0.0.1:8000/api/profile` → HTTP 200

> {"id": 1, "name": "Alice Owner", "username": "alice", "email": "[REDACTED-EMAIL]", "role": "user", "password_hash": "[REDACTED]", "ssn": "[REDACTED]"}

---

### 4. [HIGH] Mass assignment at /api/users/{id}: privileged field accepted

- **Check:** API3-MASS-ASSIGN — API3:2023 Broken Object Property Level Authorization
- **CWE:** CWE-915 · **Endpoint:** `/api/users/{id}` · **Confirmed:** yes

The API accepted 'role'/'isAdmin' in a request body and reflected an admin value. Clients can escalate their own privilege.

**Remediation:** Allowlist writable fields per endpoint (e.g. Pydantic model with only name/email); ignore or reject unknown fields.

**Fix (illustrative):**

```python
class UserUpdate(BaseModel):
    name: str | None = None  # no role/isAdmin here
```

**Evidence:** `POST http://127.0.0.1:8000/api/users/2` → HTTP 200

> {"id": 2, "name": "Bob Attacker", "username": "bob", "email": "[REDACTED-EMAIL]", "role": "admin", "password_hash": "[REDACTED]", "ssn": "[REDACTED]", "isAdmin": true}

---

### 5. [HIGH] BFLA: non-admin Account B can call admin endpoint /api/admin/users

- **Check:** API5-BFLA — API5:2023 Broken Function Level Authorization
- **CWE:** CWE-285 · **Endpoint:** `/api/admin/users` · **Confirmed:** yes

A low-privilege account received HTTP 200 from an admin-only endpoint. Function-level authorisation is not enforced.

**Remediation:** Check role on every admin function server-side (middleware/decorator), not just by hiding the button in the UI.

**Fix (illustrative):**

```python
@app.get('/api/admin/users', dependencies=[Depends(require_admin)])
```

**Evidence:** `GET http://127.0.0.1:8000/api/admin/users` → HTTP 200

> [{"id": 1, "name": "Alice Owner", "role": "user"}, {"id": 2, "name": "Bob Attacker", "role": "admin"}]

---

### 6. [HIGH] SSRF: /api/fetch fetched a server-side URL (same-host canary)

- **Check:** API7-SSRF — API7:2023 Server Side Request Forgery
- **CWE:** CWE-918 · **Endpoint:** `/api/fetch` · **Confirmed:** yes

The endpoint fetched the canary URL supplied in a parameter. If the URL is not allowlisted, an attacker can make the server request internal services or cloud metadata.

**Remediation:** Allowlist hosts/schemes, resolve + block private IPs, disable redirects to internal hosts, and never pass user input to a fetcher raw.

**Fix (illustrative):**

```python
ALLOWED_HOSTS={'example.com'}
if host not in ALLOWED_HOSTS: raise HTTPException(400)
```

**Evidence:** `GET http://127.0.0.1:8000/api/fetch?url=http://127.0.0.1:8000/api/health` → HTTP 200

> {"fetched_url": "http://127.0.0.1:8000/api/health", "status": 200, "content": "{\"status\":\"ok\",\"lab\":\"api-sentinel vulnerable demo \u2014 localhost only\"}"}

---

### 7. [MEDIUM] Third-party data is reflected unvalidated at /api/external

- **Check:** API10-UNSAFE-CONSUMPTION — API10:2023 Unsafe Consumption of APIs
- **CWE:** CWE-829 · **Endpoint:** `/api/external` · **Confirmed:** yes

Data from an external service is returned raw, including a <script> payload. Trusting third-party data without validation can lead to stored XSS and data-integrity issues downstream.

**Remediation:** Validate/sanitise third-party responses against a schema, escape on output, and fail closed when the upstream data is malformed.

**Fix (illustrative):**

```python
data = ExternalSchema.model_validate(raw)  # reject unknown fields
```

**Evidence:** `GET http://127.0.0.1:8000/api/external` → HTTP 200

> {"source": "untrusted-feed", "html": "<script>alert('xss-from-feed')</script><p>deal of the day</p>"}

---

### 8. [MEDIUM] No rate limiting observed on /api/auth/login (8 requests, no 429)

- **Check:** API4-RATE-LIMIT — API4:2023 Unrestricted Resource Consumption
- **CWE:** CWE-400 · **Endpoint:** `/api/auth/login` · **Confirmed:** yes

Eight rapid failed login attempts were answered ([401, 401, 401, 401, 401, 401, 401, 401]) with no 429 response. The login endpoint exists and did not rate-limit. Without rate limiting, login and expensive endpoints can be abused for credential guessing and resource exhaustion.

**Remediation:** Rate-limit auth + expensive endpoints (e.g. 5/min/IP + account lockout with backoff); cap page sizes and payload sizes.

**Fix (illustrative):**

```python
@limiter.limit('5/minute')
@app.post('/api/auth/login')
```

**Evidence:** `POST http://127.0.0.1:8000/api/auth/login` → HTTP 401

> 8 attempts, statuses=[401, 401, 401, 401, 401, 401, 401, 401]

---

### 9. [MEDIUM] Coupon WELCOME10 redeemed twice — no single-use enforcement

- **Check:** API6-FLOW — API6:2023 Unrestricted Access to Sensitive Business Flows
- **CWE:** CWE-840 · **Endpoint:** `/api/coupon/redeem` · **Confirmed:** yes

The same coupon code succeeded twice in a row. A single-use business flow is being abused.

**Remediation:** Mark coupons used atomically (DB transaction / unique constraint) and return an error on the second redeem.

**Fix (illustrative):**

```python
UPDATE coupons SET used_by=%s WHERE code=%s AND used_by IS NULL
```

**Evidence:** `POST http://127.0.0.1:8000/api/coupon/redeem` → HTTP 200

> {"code": "WELCOME10", "discount": "10%", "redeemed": true}

---

### 10. [MEDIUM] Business flow accepts negative quantity / zero price on /api/orders

- **Check:** API6-FLOW — API6:2023 Unrestricted Access to Sensitive Business Flows
- **CWE:** CWE-840 · **Endpoint:** `/api/orders` · **Confirmed:** yes

An order with quantity=-1 and price=0 was accepted. Sensitive flows (purchase, coupon, booking) need server-side business rules, not just client-side validation.

**Remediation:** Validate quantity > 0 and price from the server catalogue on the server; make coupons single-use and idempotent.

**Fix (illustrative):**

```python
if quantity <= 0 or price != catalogue_price(item):
    raise HTTPException(400)
```

**Evidence:** `POST http://127.0.0.1:8000/api/orders` → HTTP 201

> {"id": 3, "owner_id": 1, "item": "lab-item", "quantity": -1, "price": 0}

---

### 11. [MEDIUM] CORS allows any origin (*) on /

- **Check:** API8-CORS — API8:2023 Security Misconfiguration
- **CWE:** CWE-942 · **Endpoint:** `/` · **Confirmed:** yes

The server answered a request from an untrusted Origin (*). Combined with credentialed requests, any site can call the API as the victim.

**Remediation:** Allowlist exact origins; never use '*' with allow-credentials.

**Fix (illustrative):**

```python
allow_origins=['https://app.example.com']  # never '*'
```

**Evidence:** `GET http://127.0.0.1:8000/` → HTTP 404

> {"detail": "Not Found"}

---

### 12. [MEDIUM] CORS allows any origin (*) on /api/health

- **Check:** API8-CORS — API8:2023 Security Misconfiguration
- **CWE:** CWE-942 · **Endpoint:** `/api/health` · **Confirmed:** yes

The server answered a request from an untrusted Origin (*). Combined with credentialed requests, any site can call the API as the victim.

**Remediation:** Allowlist exact origins; never use '*' with allow-credentials.

**Fix (illustrative):**

```python
allow_origins=['https://app.example.com']  # never '*'
```

**Evidence:** `GET http://127.0.0.1:8000/api/health` → HTTP 200

> {"status": "ok", "lab": "api-sentinel vulnerable demo \u2014 localhost only"}

---

### 13. [MEDIUM] Deprecated API version /api/v0 is still live

- **Check:** API9-INVENTORY — API9:2023 Improper Inventory Management
- **CWE:** CWE-200 · **Endpoint:** `/api/v0/users` · **Confirmed:** yes

A deprecated version still answers requests. Old versions keep old, weaker auth and validation rules alive.

**Remediation:** Sunset deprecated versions with a published date; return 410 Gone after the sunset date and inventory every route in the spec.

**Fix (illustrative):**

```python
# return 410 for /api/v0/* after 2026-06-01
```

**Evidence:** `GET http://127.0.0.1:8000/api/v0/users` → HTTP 200

> [{"id": 1, "name": "Alice Owner"}, {"id": 2, "name": "Bob Attacker"}]

---

### 14. [LOW] Missing security headers on /api/health: content-security-policy, strict-transport-security, x-frame-options, x-content-type-options, referrer-policy

- **Check:** API8-MISCONFIG — API8:2023 Security Misconfiguration
- **CWE:** CWE-693 · **Endpoint:** `/api/health` · **Confirmed:** yes

HTTP 200 from /api/health is missing content-security-policy, strict-transport-security, x-frame-options, x-content-type-options, referrer-policy. Missing headers make clickjacking, MIME-sniffing and downgrade attacks easier.

**Remediation:** Set CSP, HSTS, X-Frame-Options, X-Content-Type-Options and Referrer-Policy on every response (framework middleware).

**Fix (illustrative):**

```python
app.add_middleware(SecurityHeadersMiddleware)
```

**Evidence:** `GET http://127.0.0.1:8000/api/health` → HTTP 200

> {"status": "ok", "lab": "api-sentinel vulnerable demo \u2014 localhost only"}

---

### 15. [LOW] Verbose error leaks a stack trace at /api/error

- **Check:** API8-VERBOSE-ERROR — API8:2023 Security Misconfiguration
- **CWE:** CWE-209 · **Endpoint:** `/api/error` · **Confirmed:** yes

An error response contains a stack trace, revealing internals (paths, libraries, versions) to an attacker.

**Remediation:** Return a generic error id in production; log the trace server-side only.

**Fix (illustrative):**

```python
return JSONResponse({'error': 'internal_error', 'id': rid}, 500)
```

**Evidence:** `GET http://127.0.0.1:8000/api/error` → HTTP 500

> {"detail": "Traceback (most recent call last): lab demo error\n  File \"/app/lab/app.py\", line 1, in error", "traceback": "File \"/app/lab/app.py\", line 42\nRuntimeError: lab demo error"}

---

### 16. [INFO] API documentation/spec is publicly exposed at /api/docs

- **Check:** API9-INVENTORY — API9:2023 Improper Inventory Management
- **CWE:** CWE-200 · **Endpoint:** `/api/docs` · **Confirmed:** no — verify manually

Interactive docs / the full spec are reachable without auth. Useful for developers, but it also hands an attacker the full attack surface. Restrict it in production or behind auth.

**Remediation:** Serve docs only in staging, or behind authentication in production.

**Fix (illustrative):**

```python
# docs_url=None in production
```

**Evidence:** `GET http://127.0.0.1:8000/api/docs` → HTTP 200

> 
    <!DOCTYPE html>
    <html>
    <head>
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <link type="text/css" rel="stylesheet" href="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui.css">
    <link rel="shortcut icon" href="https://fastapi.tiangolo.com/img/favicon.png">
    <title>API Sentinel Lab (vulnerable by design) - Swagger UI</title>
    </head>
    <body>
    <div id="swagger-ui">
    </div>
    <script src="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui-bundle.js"></script>
    <!-- `SwaggerUIBundle` is now available on the page --… [truncated]

---

### 17. [INFO] API documentation/spec is publicly exposed at /api/openapi.json

- **Check:** API9-INVENTORY — API9:2023 Improper Inventory Management
- **CWE:** CWE-200 · **Endpoint:** `/api/openapi.json` · **Confirmed:** no — verify manually

Interactive docs / the full spec are reachable without auth. Useful for developers, but it also hands an attacker the full attack surface. Restrict it in production or behind auth.

**Remediation:** Serve docs only in staging, or behind authentication in production.

**Fix (illustrative):**

```python
# docs_url=None in production
```

**Evidence:** `GET http://127.0.0.1:8000/api/openapi.json` → HTTP 200

> {"openapi": "3.1.0", "info": {"title": "API Sentinel Lab (vulnerable by design)", "version": "0.1.0"}, "paths": {"/api/health": {"get": {"summary": "Health", "operationId": "health_api_health_get", "responses": {"200": {"description": "Successful Response", "content": {"application/json": {"schema": {}}}}}}}, "/api/users/{user_id}": {"get": {"summary": "Get User", "operationId": "get_user_api_users__user_id__get", "parameters": [{"name": "user_id", "in": "path", "required": true, "schema": {"type": "integer", "title": "User Id"}}, {"name": "authorization", "in": "header", "required": false, "s… [truncated]

---


## Methodology

OWASP API Security Top 10 2023 (API1–API10), two-account proof (Account A owner vs Account B attacker), bounded samples (max 5 IDs), no destructive actions, no bulk exfiltration.

## Disclaimer

This report covers only the endpoints and scope tested, at the time tested. Run only against APIs you own or are explicitly authorised to test.