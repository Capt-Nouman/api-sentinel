import base64
import json
import time

from api_sentinel.jwt_utils import decode_jwt_unverified, jwt_findings


def _jwt(header: dict, payload: dict, sig: str = "sig") -> str:
    def b64(d: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    return f"{b64(header)}.{b64(payload)}.{sig}"


def test_decode_valid_jwt():
    token = _jwt({"alg": "HS256"}, {"sub": "alice", "exp": int(time.time()) + 600})
    decoded = decode_jwt_unverified(token)
    assert decoded is not None and decoded["payload"]["sub"] == "alice"


def test_decode_rejects_garbage():
    assert decode_jwt_unverified("not-a-token") is None
    assert decode_jwt_unverified("a.b") is None


def test_alg_none_flagged():
    token = _jwt({"alg": "none"}, {"sub": "alice"}, sig="")
    assert "alg-none" in jwt_findings(token)
    assert "missing-signature" in jwt_findings(token)


def test_expired_flagged():
    token = _jwt({"alg": "HS256"}, {"sub": "alice", "exp": int(time.time()) - 10})
    assert "expired" in jwt_findings(token)


def test_no_exp_flagged():
    token = _jwt({"alg": "HS256"}, {"sub": "alice"})
    assert "no-exp" in jwt_findings(token)


def test_good_jwt_has_no_critical_issues():
    token = _jwt({"alg": "HS256"}, {"sub": "alice", "exp": int(time.time()) + 600})
    assert jwt_findings(token) == []
