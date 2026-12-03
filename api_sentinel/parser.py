"""Spec parsing: OpenAPI/Swagger (JSON or YAML) + manual endpoint lists."""
from __future__ import annotations

import json
from dataclasses import dataclass, field

try:
    import yaml
except ImportError:  # PyYAML is a declared dependency; this is a safety net
    yaml = None  # type: ignore


@dataclass
class Endpoint:
    method: str
    path: str
    operation_id: str = ""
    requires_auth: bool = True
    parameters: list[str] = field(default_factory=list)
    has_id_param: bool = False

    @property
    def url_template(self) -> str:
        return self.path


def _is_id_param(name: str) -> bool:
    n = name.lower()
    return n in {"id", "user_id", "userid", "order_id", "account_id", "object_id"} or n.endswith("_id")


def parse_openapi(content: str) -> list[Endpoint]:
    """Parse an OpenAPI 3 / Swagger 2 document (JSON or YAML) into endpoints."""
    data: dict
    text = content.strip()
    if text.startswith("{"):
        data = json.loads(text)
    else:
        if yaml is None:
            raise ValueError("YAML spec needs PyYAML (pip install pyyaml).")
        data = yaml.safe_load(text)
    if not isinstance(data, dict) or "paths" not in data:
        raise ValueError("Not an OpenAPI/Swagger document: no 'paths' object.")
    endpoints: list[Endpoint] = []
    for path, methods in (data.get("paths") or {}).items():
        if not isinstance(methods, dict):
            continue
        for method, op in methods.items():
            if method.lower() not in {"get", "post", "put", "patch", "delete"}:
                continue
            op = op if isinstance(op, dict) else {}
            params = [str(p.get("name", "")) for p in (op.get("parameters") or []) if isinstance(p, dict)]
            # path-level params also count (e.g. /users/{id})
            endpoints.append(Endpoint(
                method=method.upper(),
                path=path,
                operation_id=str(op.get("operationId", "")),
                requires_auth=True,
                parameters=params,
                has_id_param=any(_is_id_param(p) for p in params) or "{id}" in path or "{user" in path or "{order" in path,
            ))
    return endpoints


def parse_manual_list(content: str) -> list[Endpoint]:
    """One endpoint per line: ``GET /api/users/{id}`` — ``#`` comments ignored."""
    endpoints: list[Endpoint] = []
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) == 2 and parts[0].upper() in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
            method, path = parts[0].upper(), parts[1].strip()
        else:
            method, path = "GET", parts[0]
        endpoints.append(Endpoint(
            method=method, path=path,
            has_id_param="{id}" in path or "{user" in path or "{order" in path,
        ))
    return endpoints


def load_spec_file(path: str) -> list[Endpoint]:
    with open(path, encoding="utf-8") as fh:
        content = fh.read()
    if path.endswith((".yaml", ".yml", ".json")):
        return parse_openapi(content)
    return parse_manual_list(content)


DEFAULT_WORDLIST = [
    "/api/users", "/api/users/{id}", "/api/orders", "/api/orders/{id}",
    "/api/admin", "/api/admin/users", "/api/profile", "/api/auth/me",
    "/api/v1/users", "/api/v2/users", "/api/docs", "/api/openapi.json",
    "/api/swagger.json", "/api/health", "/api/coupons", "/api/files",
]
