"""DELIBERATELY VULNERABLE demo API — for api-sentinel demos ONLY.

⚠️  WARNING: this app is vulnerable BY DESIGN. It binds 127.0.0.1 only,
uses fake data, and must NEVER be deployed, exposed, or run with real data.
Run it only via demo.sh, on your own machine, for a few minutes.

Intentional flaws (each maps to an OWASP API Top 10 check):
- API1 BOLA: /api/users/{id} and /api/orders/{id} ignore the caller.
- API2: /api/auth/me accepts an unsigned (alg=none) JWT; /api/auth/login has no rate limit.
- API3: /api/profile returns password_hash + ssn; POST /api/users/{id} accepts role/isAdmin.
- API5 BFLA: /api/admin/users checks only that *some* token exists, not the role.
- API6: /api/orders accepts quantity=-1/price=0; /api/coupon/redeem is reusable.
- API7 SSRF: /api/fetch?url= fetches the supplied URL (same-host canary in the demo).
- API8: no security headers, CORS *, /api/error returns a stack trace.
- API9: /api/v0/users still live; /api/docs + /api/openapi.json public.
- API10: /api/external reflects untrusted third-party HTML raw.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from copy import deepcopy

import httpx
from fastapi import FastAPI, Header, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

app = FastAPI(title="API Sentinel Lab (vulnerable by design)", docs_url="/api/docs",
              openapi_url="/api/openapi.json")
# Intentionally permissive CORS — this is the flaw (API8).
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

USERS = {
    1: {"id": 1, "name": "Alice Owner", "username": "alice", "email": "alice@example.local",
        "role": "user", "password_hash": "fake-hash-alice", "ssn": "000-00-0001"},
    2: {"id": 2, "name": "Bob Attacker", "username": "bob", "email": "bob@example.local",
        "role": "user", "password_hash": "fake-hash-bob", "ssn": "000-00-0002"},
}
ORDERS = {
    1: {"id": 1, "owner_id": 1, "item": "lab-item", "quantity": 1, "price": 10},
    2: {"id": 2, "owner_id": 2, "item": "lab-item", "quantity": 2, "price": 20},
}
COUPONS_USED: set[str] = set()
TOKENS = {"alice-token": 1, "bob-token": 2, "admin-token": 1}  # fake bearer tokens, lab only


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unsigned_jwt() -> str:
    header = _b64(json.dumps({"alg": "none", "typ": "JWT"}).encode())
    payload = _b64(json.dumps({"sub": "alice", "exp": int(time.time()) - 3600}).encode())
    return f"{header}.{payload}."  # expired AND unsigned — both flaws, on purpose


def _caller(authorization: str | None) -> int | None:
    if not authorization:
        return None
    token = authorization.replace("Bearer ", "").strip()
    if token in TOKENS:
        return TOKENS[token]
    if token.count(".") == 2:  # FLAW (API2): accept an alg=none JWT as Alice
        try:
            payload = json.loads(base64.urlsafe_b64decode(token.split(".")[1] + "=="))
            if payload.get("sub") == "alice":
                return 1
        except Exception:
            return None
    return None


@app.get("/api/health")
def health():
    return {"status": "ok", "lab": "api-sentinel vulnerable demo — localhost only"}


@app.get("/api/users/{user_id}")
def get_user(user_id: int, authorization: str | None = Header(None)):
    # FLAW (API1): no check that caller == user_id.
    if _caller(authorization) is None:
        return JSONResponse({"detail": "Not authenticated"}, 401)
    user = USERS.get(user_id)
    return user or JSONResponse({"detail": "Not found"}, 404)


@app.post("/api/users/{user_id}")
async def update_user(user_id: int, request: Request, authorization: str | None = Header(None)):
    # FLAW (API3): mass assignment — any field in the body is applied.
    if _caller(authorization) is None:
        return JSONResponse({"detail": "Not authenticated"}, 401)
    body = await request.json()
    user = deepcopy(USERS.get(user_id, {"id": user_id, "name": "Unknown", "role": "user"}))
    user.update(body)
    USERS[user_id] = user
    return user


@app.get("/api/orders/{order_id}")
def get_order(order_id: int, authorization: str | None = Header(None)):
    # FLAW (API1): no ownership check.
    if _caller(authorization) is None:
        return JSONResponse({"detail": "Not authenticated"}, 401)
    return ORDERS.get(order_id) or JSONResponse({"detail": "Not found"}, 404)


@app.post("/api/orders")
async def create_order(request: Request, authorization: str | None = Header(None)):
    # FLAW (API6): no business validation.
    if _caller(authorization) is None:
        return JSONResponse({"detail": "Not authenticated"}, 401)
    body = await request.json()
    order = {"id": max(ORDERS) + 1, "owner_id": _caller(authorization), **body}
    ORDERS[order["id"]] = order
    return JSONResponse(order, 201)


@app.post("/api/coupon/redeem")
async def redeem_coupon(request: Request, authorization: str | None = Header(None)):
    # FLAW (API6): coupon never marked used.
    if _caller(authorization) is None:
        return JSONResponse({"detail": "Not authenticated"}, 401)
    body = await request.json()
    return {"code": body.get("code"), "discount": "10%", "redeemed": True}


@app.get("/api/admin/users")
def admin_users(authorization: str | None = Header(None)):
    # FLAW (API5): only checks a token exists, not the role.
    if _caller(authorization) is None:
        return JSONResponse({"detail": "Not authenticated"}, 401)
    return [{"id": u["id"], "name": u["name"], "role": u["role"]} for u in USERS.values()]


@app.get("/api/profile")
def profile(authorization: str | None = Header(None)):
    # FLAW (API3): returns the full record, secrets included.
    uid = _caller(authorization)
    if uid is None:
        return JSONResponse({"detail": "Not authenticated"}, 401)
    return USERS[uid]


@app.get("/api/auth/me")
def me(authorization: str | None = Header(None)):
    uid = _caller(authorization)
    if uid is None:
        return JSONResponse({"detail": "Not authenticated"}, 401)
    return {"id": uid, "name": USERS[uid]["name"], "token_type": "lab"}


@app.post("/api/auth/login")
async def login(request: Request):
    # FLAW (API2/API4): no rate limit; returns an expired unsigned JWT.
    body = await request.json()
    if body.get("username") == "alice":
        return {"access_token": _unsigned_jwt(), "token_type": "bearer"}
    return JSONResponse({"detail": "Invalid credentials"}, 401)


@app.get("/api/fetch")
async def fetch_url(url: str, authorization: str | None = Header(None)):
    # FLAW (API7): fetches a caller-supplied URL. Demo canary is same-host only.
    if _caller(authorization) is None:
        return JSONResponse({"detail": "Not authenticated"}, 401)
    try:
        async with httpx.AsyncClient(timeout=5, trust_env=False) as client:
            r = await client.get(url)
        return {"fetched_url": url, "status": r.status_code, "content": r.text[:500]}
    except Exception as exc:
        return JSONResponse({"detail": f"fetch failed: {exc}"}, 502)


@app.get("/api/error")
def error():
    # FLAW (API8): verbose stack trace.
    try:
        raise RuntimeError("Traceback (most recent call last): lab demo error\n  File \"/app/lab/app.py\", line 1, in error")
    except RuntimeError as exc:
        return JSONResponse({"detail": str(exc), "traceback": "File \"/app/lab/app.py\", line 42\nRuntimeError: lab demo error"}, 500)


@app.get("/api/v0/users")
def v0_users(authorization: str | None = Header(None)):
    # FLAW (API9): deprecated version still live.
    if _caller(authorization) is None:
        return JSONResponse({"detail": "Not authenticated"}, 401)
    return [{"id": u["id"], "name": u["name"]} for u in USERS.values()]


@app.get("/api/external")
def external(authorization: str | None = Header(None)):
    # FLAW (API10): untrusted third-party content reflected raw.
    if _caller(authorization) is None:
        return JSONResponse({"detail": "Not authenticated"}, 401)
    return {"source": "untrusted-feed", "html": "<script>alert('xss-from-feed')</script><p>deal of the day</p>"}


if __name__ == "__main__":
    import uvicorn
    print("⚠️  VULNERABLE-BY-DESIGN lab — 127.0.0.1 only, fake data only. Never deploy.")
    uvicorn.run(app, host="127.0.0.1", port=8000, log_level="warning")
