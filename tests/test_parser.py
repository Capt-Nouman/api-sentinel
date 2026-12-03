from api_sentinel.parser import parse_manual_list, parse_openapi

SAMPLE_JSON = """{"openapi": "3.0.0", "paths": {
  "/api/users/{id}": {"get": {"operationId": "getUser", "parameters": [{"name": "id", "in": "path"}]}},
  "/api/orders": {"post": {"operationId": "createOrder"}}
}}"""

SAMPLE_YAML = """openapi: 3.0.0
paths:
  /api/users/{id}:
    get:
      operationId: getUser
      parameters:
        - {name: id, in: path}
"""


def test_parse_openapi_json():
    eps = parse_openapi(SAMPLE_JSON)
    assert len(eps) == 2
    user = [e for e in eps if e.path == "/api/users/{id}"][0]
    assert user.method == "GET" and user.has_id_param is True
    assert [e for e in eps if e.path == "/api/orders"][0].method == "POST"


def test_parse_openapi_yaml():
    eps = parse_openapi(SAMPLE_YAML)
    assert len(eps) == 1 and eps[0].has_id_param


def test_parse_openapi_rejects_non_spec():
    import pytest
    with pytest.raises(ValueError):
        parse_openapi('{"foo": 1}')


def test_parse_manual_list():
    eps = parse_manual_list("GET /api/users/{id}\n# comment\nPOST /api/orders\n/api/health\n")
    assert [(e.method, e.path) for e in eps] == [
        ("GET", "/api/users/{id}"), ("POST", "/api/orders"), ("GET", "/api/health")]
    assert eps[0].has_id_param is True
