import pytest

from api_sentinel.scope import Scope, ScopeError, check_scope


def test_refuses_without_authorisation():
    with pytest.raises(ScopeError):
        check_scope(Scope(target="https://api.example.com", allowed_hosts={"api.example.com"}))


def test_refuses_host_not_in_scope_file():
    with pytest.raises(ScopeError):
        check_scope(Scope(target="https://other.example.com",
                          allowed_hosts={"api.example.com"}, authorized=True))


def test_allows_in_scope_authorised_host():
    check_scope(Scope(target="https://api.example.com",
                      allowed_hosts={"api.example.com"}, authorized=True))


def test_refuses_metadata_host():
    with pytest.raises(ScopeError):
        check_scope(Scope(target="http://169.254.169.254/latest/meta-data/",
                          authorized=True, allowed_hosts={"169.254.169.254"}))


def test_refuses_private_ip():
    with pytest.raises(ScopeError):
        check_scope(Scope(target="http://10.0.0.5/api", authorized=True,
                          allowed_hosts={"10.0.0.5"}))


def test_localhost_needs_own_lab_flag():
    with pytest.raises(ScopeError):
        check_scope(Scope(target="http://127.0.0.1:8000"))
    check_scope(Scope(target="http://127.0.0.1:8000", own_lab=True))


def test_refuses_non_http_target():
    with pytest.raises(ScopeError):
        check_scope(Scope(target="ftp://example.com", authorized=True,
                          allowed_hosts={"example.com"}))


def test_max_ids_bounds():
    with pytest.raises(ScopeError):
        check_scope(Scope(target="http://127.0.0.1:8000", own_lab=True, max_ids=99))
