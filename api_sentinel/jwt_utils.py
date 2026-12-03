"""Minimal JWT inspection — decode only, never trust, never forge.

Checks (read-only, no signing):
- ``alg: none`` accepted by a server is a critical flaw (API2).
- Expired tokens (``exp`` in the past) that still work.
- Weak / guessable structure: empty signature, ``kid`` pointing at a file, etc.
No secret is brute-forced here — that is credential attack tooling and
is explicitly out of scope.
"""
from __future__ import annotations

import base64
import binascii
import json
import time


def _b64url_decode(segment: str) -> bytes:
    segment += "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment.encode())


def decode_jwt_unverified(token: str) -> dict | None:
    """Return {header, payload, signature_present} or None if not a JWT."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        return None
    try:
        header = json.loads(_b64url_decode(parts[0]))
        payload = json.loads(_b64url_decode(parts[1]))
    except (ValueError, binascii.Error, UnicodeDecodeError):
        return None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None
    return {"header": header, "payload": payload, "signature_present": bool(parts[2])}


def jwt_findings(token: str) -> list[str]:
    """Pure, testable checks on a token string. Returns issue codes."""
    issues: list[str] = []
    decoded = decode_jwt_unverified(token)
    if decoded is None:
        return ["not-a-jwt"]
    header, payload = decoded["header"], decoded["payload"]
    if str(header.get("alg", "")).lower() == "none":
        issues.append("alg-none")
    if not decoded["signature_present"]:
        issues.append("missing-signature")
    if "exp" in payload:
        try:
            if float(payload["exp"]) < time.time():
                issues.append("expired")
        except (TypeError, ValueError):
            issues.append("bad-exp")
    else:
        issues.append("no-exp")
    if "kid" in header and str(header["kid"]).startswith(("/")):
        issues.append("kid-path-traversal-risk")
    return issues
