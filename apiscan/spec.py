"""Parser de specs OpenAPI 3.x / Swagger 2.0 -> lista de Endpoint."""
from __future__ import annotations

import json

from .models import Endpoint

_HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}


def _resolve_ref(spec: dict, ref: str) -> dict:
    """Resuelve un $ref local (#/components/...)."""
    if not ref.startswith("#/"):
        return {}
    node = spec
    for part in ref[2:].split("/"):
        node = node.get(part, {})
    return node


def _extract_body_props(spec: dict, operation: dict) -> list:
    """Nombres de propiedades del request body (para mass assignment)."""
    props = []
    body = operation.get("requestBody", {})
    if "$ref" in body:
        body = _resolve_ref(spec, body["$ref"])
    content = body.get("content", {})
    for media in content.values():
        schema = media.get("schema", {})
        if "$ref" in schema:
            schema = _resolve_ref(spec, schema["$ref"])
        props.extend(schema.get("properties", {}).keys())
    return list(dict.fromkeys(props))


def load_endpoints(spec_path: str) -> tuple:
    """Devuelve (endpoints, info_spec)."""
    with open(spec_path, "r", encoding="utf-8") as fh:
        spec = json.load(fh)

    info = {
        "title": spec.get("info", {}).get("title", "API"),
        "version": spec.get("info", {}).get("version", "?"),
        "openapi": spec.get("openapi", spec.get("swagger", "?")),
        "global_security": spec.get("security", []),
    }

    endpoints = []
    for path, path_item in spec.get("paths", {}).items():
        common_params = path_item.get("parameters", [])
        for method, operation in path_item.items():
            if method.lower() not in _HTTP_METHODS:
                continue
            if not isinstance(operation, dict):
                continue
            params = list(common_params) + operation.get("parameters", [])
            # Resolver refs de parámetros
            resolved = []
            for p in params:
                if "$ref" in p:
                    p = _resolve_ref(spec, p["$ref"])
                resolved.append(p)
            security = operation.get("security", info["global_security"])
            endpoints.append(Endpoint(
                method=method.upper(),
                path=path,
                parameters=resolved,
                request_body_props=_extract_body_props(spec, operation),
                security=security,
            ))
    return endpoints, info


def sample_path(endpoint: Endpoint) -> str:
    """Sustituye {param} de ruta por valores de muestra para poder llamar."""
    path = endpoint.path
    for p in endpoint.parameters:
        if p.get("in") == "path":
            name = p.get("name", "")
            sample = "1"
            schema = p.get("schema", {})
            if schema.get("type") == "string":
                sample = "test"
            path = path.replace("{" + name + "}", sample)
    return path
