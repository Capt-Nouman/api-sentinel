"""Redact secrets / PII from evidence before it is stored or reported.

Never write a real password, token, session cookie, card number or
government ID into a report. Evidence keeps structure, not values.
"""
from __future__ import annotations

import re

# (compiled pattern, replacement label)
_PATTERNS: list[tuple[re.Pattern, str]] = [
    (re.compile(r"(?i)(authorization\s*:\s*bearer\s+)[^\s,;]+"), r"\1[REDACTED-TOKEN]"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._\-~+/=]{8,}"), r"\1[REDACTED-TOKEN]"),
    (re.compile(r"(?i)(\"?(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token)\"?\s*[:=]\s*\"?)[^\"',}\s]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(set-cookie\s*:\s*)[^\r\n]+"), r"\1[REDACTED-COOKIE]"),
    (re.compile(r"\b\d{13,19}\b"), "[REDACTED-CARD]"),  # card-like numbers
    (re.compile(r"\b\d{5}-\d{7}-\d\b"), "[REDACTED-CNIC]"),  # PK CNIC pattern
    (re.compile(r"(?i)(\"?(?:ssn|social_security)\"?\s*:\s*\"?)[^\"',}]+"), r"\1[REDACTED]"),
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "[REDACTED-EMAIL]"),
]

# Field-name fragments whose values are dropped entirely when a JSON body is
# summarised. Substring-matched, so password_hash / api-key / auth_token etc.
# are all covered — an exact-match list silently missed "password_hash".
_SENSITIVE_KEYS = {
    "password", "passwd", "pwd", "secret", "token", "api_key", "apikey",
    "session", "cookie", "ssn", "card_number", "cvv", "private_key",
    "authorization",
}


def redact_text(text: str) -> str:
    if not text:
        return text
    out = text
    for pattern, replacement in _PATTERNS:
        out = pattern.sub(replacement, out)
    return out


def redact_value(key: str, value: object) -> object:
    lowered = key.lower()
    if any(fragment in lowered for fragment in _SENSITIVE_KEYS):
        return "[REDACTED]"
    if isinstance(value, str):
        return redact_text(value)
    return value


def summarise_body(body: object, max_chars: int = 600) -> str:
    """Return a short, redacted summary of a response body (structure, not secrets)."""
    import json

    if body is None:
        return ""
    if isinstance(body, (dict, list)):
        cleaned = _clean_json(body)
        text = json.dumps(cleaned, default=str)
    else:
        text = str(body)
    text = redact_text(text)
    return text[:max_chars] + ("… [truncated]" if len(text) > max_chars else "")


def _clean_json(obj: object) -> object:
    if isinstance(obj, dict):
        return {k: redact_value(k, _clean_json(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_clean_json(v) for v in obj[:10]]
    if isinstance(obj, str):
        return redact_text(obj)
    return obj
