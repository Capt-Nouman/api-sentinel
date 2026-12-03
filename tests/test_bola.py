"""BOLA detection logic (pure) + end-to-end against the vulnerable lab."""
import httpx
import pytest

from api_sentinel.checks.all_checks import check_api1_bola, is_bola_evidence
from api_sentinel.config import SentinelConfig
from api_sentinel.parser import Endpoint
from lab.app import app as lab_app


def test_bola_evidence_same_body_is_bola():
    assert is_bola_evidence(200, 200, {"id": 1, "name": "Alice"}, {"id": 1, "name": "Alice"})


def test_bola_evidence_b_blocked_is_not_bola():
    assert not is_bola_evidence(200, 403, {"id": 1}, {"detail": "Forbidden"})
    assert not is_bola_evidence(200, 404, {"id": 1}, {"detail": "Not found"})


def test_bola_evidence_a_not_found_is_not_bola():
    assert not is_bola_evidence(404, 200, None, {"id": 1})


@pytest.mark.asyncio
async def test_bola_found_in_lab():
    transport = httpx.ASGITransport(app=lab_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        cfg = SentinelConfig(token_a="alice-token", token_b="bob-token")
        findings = await check_api1_bola(
            client, "http://test",
            [Endpoint(method="GET", path="/api/users/{id}", has_id_param=True)],
            cfg)
    assert findings, "lab should be BOLA-vulnerable"
    assert findings[0].check_id == "API1-BOLA"
    assert findings[0].severity.value == "critical"
    assert "BOLA" in findings[0].title


@pytest.mark.asyncio
async def test_bola_skipped_without_two_tokens():
    transport = httpx.ASGITransport(app=lab_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        cfg = SentinelConfig(token_a="alice-token", token_b="")
        findings = await check_api1_bola(
            client, "http://test",
            [Endpoint(method="GET", path="/api/users/{id}", has_id_param=True)],
            cfg)
    assert findings == []
