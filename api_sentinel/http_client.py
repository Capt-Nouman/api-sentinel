"""Async HTTP client — bounded concurrency, timeouts, retries."""
from __future__ import annotations

import httpx


def build_client(timeout: float = 10.0, concurrency: int = 5) -> httpx.AsyncClient:
    limits = httpx.Limits(max_connections=concurrency, max_keepalive_connections=concurrency)
    transport = httpx.AsyncHTTPTransport(retries=2)
    # trust_env=False: target traffic (which may carry test tokens) must never
    # be routed through an ambient HTTP proxy, and localhost lab traffic must
    # never be proxied. This also makes runs reproducible on any machine.
    return httpx.AsyncClient(timeout=timeout, limits=limits, transport=transport,
                             trust_env=False,
                             headers={"User-Agent": "api-sentinel/0.1.0 (authorized assessment)"},
                             follow_redirects=False)
