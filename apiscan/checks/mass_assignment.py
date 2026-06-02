"""Mass assignment / Broken Object Property Level Authorization (API3).

Envía propiedades sensibles no declaradas (isAdmin, role, etc.) en cuerpos de
escritura y observa si el servidor las acepta/refleja. Por defecto NO crea datos
reales salvo perfil 'aggressive'; en perfiles menores solo prueba sobre rutas
que el spec marca como idempotentes o se omite si skip_destructive.
"""
from __future__ import annotations

from .base import BaseCheck, CheckContext
from ..models import Endpoint, Finding, Severity, OwaspApi
from ..spec import sample_path

_SENSITIVE_FIELDS = {
    "isAdmin": True, "is_admin": True, "admin": True, "role": "admin",
    "roles": ["admin"], "is_superuser": True, "verified": True,
    "account_balance": 999999, "permissions": ["*"],
}


class MassAssignmentCheck(BaseCheck):
    id = "MASS-ASSIGN"
    name = "Mass assignment (property level authorization)"
    per_endpoint = True
    min_profile = "aggressive"   # implica escritura -> solo perfil alto

    def run_endpoint(self, ctx: CheckContext, ep: Endpoint) -> list:
        if ep.method not in ("POST", "PUT", "PATCH"):
            return []
        if ctx.cfg.skip_destructive and ep.method in ("PUT", "PATCH"):
            # PUT/PATCH suelen modificar recursos existentes; los omitimos por seguridad
            return []
        # Construimos un cuerpo con las propiedades legítimas (placeholder) + sensibles
        body = {prop: "test" for prop in ep.request_body_props
                if prop not in _SENSITIVE_FIELDS}
        injected = {k: v for k, v in _SENSITIVE_FIELDS.items()}
        payload = {**body, **injected}
        ident = ctx.cfg.primary_identity
        headers = dict(ident.headers) if ident else {}
        try:
            r = ctx.client.request(ep.method, sample_path(ep), json=payload, headers=headers)
        except Exception:
            return []
        if r.status_code >= 400:
            return []
        # Heurística: si la respuesta refleja alguno de los campos sensibles con
        # el valor inyectado, es señal fuerte de mass assignment.
        resp = (r.text or "").lower()
        reflected = [k for k, v in injected.items()
                     if k.lower() in resp and str(v).lower().strip("[]'\" ") in resp]
        if reflected:
            return [Finding(
                "MASS-ASSIGN-REFLECT", "Mass assignment: propiedades sensibles aceptadas",
                Severity.HIGH, OwaspApi.API3, ep.label,
                "El servidor acepta y refleja propiedades privilegiadas no previstas "
                f"({', '.join(reflected)}), permitiendo escalada de privilegios.",
                f"Campos inyectados reflejados: {reflected} (HTTP {r.status_code})",
                "Usa allowlist explícita de campos editables por el cliente (DTOs); "
                "nunca vincules el cuerpo directamente al modelo de datos.",
                confidence="Firm",
                references=["https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/"])]
        # Aceptado pero sin reflejar: tentativo
        return [Finding(
            "MASS-ASSIGN-ACCEPT", "Propiedades extra aceptadas (revisión manual)",
            Severity.MEDIUM, OwaspApi.API3, ep.label,
            "El servidor responde 2xx ante propiedades sensibles inyectadas; verifica si "
            "se persistieron.",
            f"HTTP {r.status_code} con campos inyectados.",
            "Confirma manualmente si los campos se almacenaron y restringe los campos "
            "editables.", confidence="Tentative")]
