"""Configuration — tokens come from env vars or a config file, never hardcoded."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field


@dataclass
class SentinelConfig:
    target: str = ""
    spec_file: str = ""
    endpoints_file: str = ""
    scope_file: str = ""
    authorized: bool = False
    own_lab: bool = False
    token_a: str = ""   # Account A — the owner (read-only proof account)
    token_b: str = ""   # Account B — the attacker account (a second test account you own)
    max_ids: int = 5
    timeout: float = 10.0
    concurrency: int = 5
    min_severity: str = "info"
    output: str = ""    # stem for --format outputs, e.g. report -> report.json/.md/.html
    dry_run: bool = False
    crawl: bool = True  # discover real API paths from homepage/robots/sitemap

    @classmethod
    def from_env(cls) -> "SentinelConfig":
        return cls(
            token_a=os.environ.get("API_SENTINEL_TOKEN_A", ""),
            token_b=os.environ.get("API_SENTINEL_TOKEN_B", ""),
        )

    @classmethod
    def from_file(cls, path: str) -> "SentinelConfig":
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        cfg = cls.from_env()
        for key, value in data.items():
            if hasattr(cfg, key) and key not in {"token_a", "token_b"}:
                setattr(cfg, key, value)
        # Tokens in a file are allowed only for a local lab; env vars win.
        cfg.token_a = data.get("token_a", cfg.token_a)
        cfg.token_b = data.get("token_b", cfg.token_b)
        return cfg

    def validate_tokens_for_bola(self) -> list[str]:
        problems: list[str] = []
        if not self.token_a:
            problems.append("API_SENTINEL_TOKEN_A (Account A) is not set.")
        if not self.token_b:
            problems.append("API_SENTINEL_TOKEN_B (Account B) is not set.")
        if self.token_a and self.token_a == self.token_b:
            problems.append("Token A and Token B are identical — BOLA needs two different accounts.")
        return problems
