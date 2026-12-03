"""Safety gate — runs BEFORE any request is sent.

Rules (fail closed):
- A target is only tested when the operator proves authorisation:
  ``--authorized`` PLUS a scope file listing allowed hosts, OR
  ``--i-own-this-lab`` for a localhost lab.
- Private / loopback / link-local / cloud-metadata IPs are refused
  unless the target is an explicit localhost lab (127.0.0.1 / ::1).
- No credential stuffing, no bulk ID enumeration (max 5 IDs by default).
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from urllib.parse import urlparse

BLOCKED_HOSTS = {"169.254.169.254", "metadata.google.internal", "metadata.google.com"}
MAX_IDS_DEFAULT = 5


class ScopeError(ValueError):
    """Raised when the safety gate refuses to run."""


@dataclass
class Scope:
    target: str
    allowed_hosts: set[str] = field(default_factory=set)
    authorized: bool = False
    own_lab: bool = False
    max_ids: int = MAX_IDS_DEFAULT

    @property
    def host(self) -> str:
        return urlparse(self.target).hostname or ""

    @property
    def is_localhost(self) -> bool:
        return self.host in {"127.0.0.1", "localhost", "::1"}


def load_scope_file(path: str) -> set[str]:
    """One allowed host (or URL) per line; ``#`` comments ignored."""
    hosts: set[str] = set()
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            host = urlparse(line).hostname or line
            hosts.add(host.lower())
    return hosts


def _is_private_ip(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_private or ipaddress.ip_address(host).is_link_local
    except ValueError:
        return False  # a hostname — resolved hosts are checked by the caller via allowlist


def check_scope(scope: Scope) -> None:
    """Raise ScopeError unless this run is explicitly authorised and in scope."""
    if not scope.target:
        raise ScopeError("No --target given.")
    parsed = urlparse(scope.target)
    if parsed.scheme not in {"http", "https"}:
        raise ScopeError(f"Target must be http(s), got: {scope.target!r}")
    if not parsed.hostname:
        raise ScopeError(f"Target has no host: {scope.target!r}")

    if scope.max_ids < 1 or scope.max_ids > 20:
        raise ScopeError("max-ids must be between 1 and 20 (default 5).")

    host = scope.host.lower()
    if host in BLOCKED_HOSTS:
        raise ScopeError(f"Refused: {host} is a cloud-metadata host. Never probe it.")

    if scope.is_localhost:
        if not scope.own_lab:
            raise ScopeError(
                "Localhost target requires --i-own-this-lab "
                "(use it only for your own lab, e.g. lab/ in this repo)."
            )
        return  # localhost lab, explicitly owned — allowed

    # Non-localhost: private IPs are never allowed, and a scope file is mandatory.
    if _is_private_ip(host):
        raise ScopeError(f"Refused: {host} is a private IP. Test only in-scope public assets.")
    if not scope.authorized:
        raise ScopeError(
            "Refused: no authorisation. Pass --authorized AND --scope-file "
            "listing this host, or use --i-own-this-lab for your own localhost lab."
        )
    if host not in scope.allowed_hosts:
        raise ScopeError(
            f"Refused: host {host!r} is not in the scope file. "
            f"Allowed: {sorted(scope.allowed_hosts) or '(none)'}"
        )
