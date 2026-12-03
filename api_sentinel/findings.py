"""Finding model — one verified (or suspected) issue, with OWASP/CWE mapping.

Severity order: critical > high > medium > low > info.
A finding is only recorded when the check has evidence (a real
request/response pair). Unproven suspicions are recorded as ``info``
with ``confirmed=False`` and must never be presented as a confirmed bug.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}[self.value]


@dataclass
class Evidence:
    method: str = ""
    url: str = ""
    status_code: int | None = None
    request_summary: str = ""
    response_summary: str = ""  # already redacted by the caller


@dataclass
class Finding:
    check_id: str          # e.g. "API1-BOLA"
    owasp: str             # e.g. "API1:2023 Broken Object Level Authorization"
    cwe: str               # e.g. "CWE-639"
    title: str
    severity: Severity
    description: str
    remediation: str
    fix_snippet: str = ""
    endpoint: str = ""
    confirmed: bool = True
    evidence: Evidence = field(default_factory=Evidence)

    def to_dict(self) -> dict:
        return {
            "check_id": self.check_id,
            "owasp": self.owasp,
            "cwe": self.cwe,
            "title": self.title,
            "severity": self.severity.value,
            "description": self.description,
            "remediation": self.remediation,
            "fix_snippet": self.fix_snippet,
            "endpoint": self.endpoint,
            "confirmed": self.confirmed,
            "evidence": {
                "method": self.evidence.method,
                "url": self.evidence.url,
                "status_code": self.evidence.status_code,
                "request_summary": self.evidence.request_summary,
                "response_summary": self.evidence.response_summary,
            },
        }


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-f.severity.rank, f.check_id, f.endpoint))
