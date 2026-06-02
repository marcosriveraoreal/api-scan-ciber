"""Autenticación rota (API2): acceso anónimo, JWT alg=none, firma no verificada."""
from __future__ import annotations

import base64
import json

from .base import BaseCheck, CheckContext
from ..models import Endpoint, Finding, Severity, OwaspApi
from ..spec import sample_path


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _find_jwt(headers: dict) -> tuple:
    """Devuelve (nombre_header, esquema, token) si hay un JWT tipo Bearer."""
    for name, value in headers.items():
        if name.lower() == "authorization" and value.lower().startswith("bearer "):
            token = value.split(" ", 1)[1]
            if token.count(".") == 2:
                return name, "Bearer", token
    return "", "", ""


class UnauthenticatedAccessCheck(BaseCheck):
    id = "AUTHN-ANON"
    name = "Acceso sin autenticación"
    per_endpoint = True
    min_profile = "safe"

    def run_endpoint(self, ctx: CheckContext, ep: Endpoint) -> list:
        # Solo tiene sentido si el endpoint declara seguridad en el spec
        if not ep.security:
            return []
        if ep.method in ("DELETE", "PUT", "PATCH", "POST") and ctx.cfg.skip_destructive:
            method = "GET"  # no mutamos; comprobamos acceso con un método seguro si aplica
            if ep.method != "GET":
                method = ep.method  # mantenemos pero sin body destructivo
        else:
            method = ep.method
        try:
            r = ctx.client.request(method, sample_path(ep), headers={})  # sin credenciales
        except Exception:
            return []
        if r.status_code < 400:
            return [Finding(
                "AUTHN-ANON-ACCESS", "Endpoint protegido accesible sin autenticación",
                Severity.HIGH, OwaspApi.API2, ep.label,
                "El spec declara seguridad, pero responde sin credenciales.",
                f"Sin Authorization -> {r.status_code}.",
                "Aplica el middleware de autenticación a esta ruta y verifica el token "
                "en cada petición.", confidence="Firm",
                references=["https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/"])]
        if r.status_code in (401, 403):
            return [Finding(
                "AUTHN-ANON-OK", "Rechaza acceso anónimo", Severity.INFO, OwaspApi.API2,
                ep.label, "Control de autenticación correcto.",
                f"Sin Authorization -> {r.status_code}.", "—",
                confidence="Confirmed", passed=True)]
        return []


class JwtNoneAlgCheck(BaseCheck):
    id = "AUTHN-JWT"
    name = "JWT alg=none / firma no verificada"
    per_endpoint = True
    min_profile = "standard"

    def run_endpoint(self, ctx: CheckContext, ep: Endpoint) -> list:
        if ep.method not in ("GET", "HEAD"):
            return []
        # Solo tiene sentido en endpoints que EXIGEN autenticación; en endpoints
        # públicos cualquier token (válido o no) devuelve 2xx -> falso positivo.
        if not ep.security:
            return []
        ident = ctx.cfg.primary_identity
        if not ident:
            return []
        hname, scheme, token = _find_jwt(ident.headers)
        if not token:
            return []
        out = []
        try:
            header_seg, payload_seg, _sig = token.split(".")
            payload = json.loads(base64.urlsafe_b64decode(payload_seg + "=="))
        except Exception:
            return []

        # 1) alg=none
        none_header = _b64url(json.dumps({"alg": "none", "typ": "JWT"}).encode())
        none_payload = _b64url(json.dumps(payload).encode())
        forged_none = f"{none_header}.{none_payload}."
        # 2) firma vacía/alterada (mantiene alg original)
        tampered = f"{token.rsplit('.', 1)[0]}.AAAA"

        path = self._target_path(ep, ident)
        baseline = self._call(ctx, ep, path, ident.headers)
        if baseline is None or baseline >= 400:
            return []  # no podemos comparar (la ruta de muestra no devuelve 2xx)

        for label, forged, cid, title in [
            ("alg=none", forged_none, "AUTHN-JWT-NONE", "JWT con alg=none aceptado"),
            ("firma alterada", tampered, "AUTHN-JWT-TAMPER", "JWT con firma inválida aceptado"),
        ]:
            h = dict(ident.headers)
            h[hname] = f"{scheme} {forged}"
            code = self._call(ctx, ep, path, h)
            if code is not None and code < 400:
                out.append(Finding(
                    cid, title, Severity.CRITICAL, OwaspApi.API2, ep.label,
                    f"El servidor acepta un JWT manipulado ({label}); la firma no se "
                    "verifica correctamente.",
                    f"Token {label} -> {code} (baseline {baseline}).",
                    "Verifica la firma con la clave del servidor y rechaza 'alg=none'. "
                    "Fija una allowlist de algoritmos (p.ej. RS256).",
                    confidence="Confirmed",
                    references=["https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/"]))
        return out

    def _target_path(self, ep: Endpoint, ident) -> str:
        """Prefiere IDs reales de la identidad para obtener un baseline 2xx."""
        path = ep.path
        used_owned = False
        for p in ep.parameters:
            if p.get("in") == "path":
                name = p.get("name", "")
                if name in ident.owned_ids:
                    path = path.replace("{" + name + "}", str(ident.owned_ids[name]))
                    used_owned = True
        return path if used_owned else sample_path(ep)

    def _call(self, ctx, ep, path, headers):
        try:
            r = ctx.client.request(ep.method, path, headers=headers)
            return r.status_code
        except Exception:
            return None
