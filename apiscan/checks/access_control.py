"""Control de acceso: BOLA/IDOR (API1) y BFLA (API5).

Estrategia BOLA: con dos identidades, la identidad B intenta acceder a un objeto
propiedad de la identidad A. Si lo consigue (2xx con datos), es BOLA confirmado.
Sin segunda identidad, se hace una sonda tentativa de enumeración de IDs vecinos.
"""
from __future__ import annotations

import re

from .base import BaseCheck, CheckContext
from ..models import Endpoint, Finding, Severity, OwaspApi

_ID_PARAM_RE = re.compile(r"\{([^}]+)\}")


def _path_id_params(ep: Endpoint) -> list:
    return [p.get("name") for p in ep.parameters if p.get("in") == "path"]


def _build_path(template: str, values: dict) -> str:
    out = template
    for name, val in values.items():
        out = out.replace("{" + name + "}", str(val))
    # rellenar cualquier parámetro restante con un valor neutro
    out = _ID_PARAM_RE.sub("1", out)
    return out


class BolaCheck(BaseCheck):
    id = "BOLA"
    name = "Broken Object Level Authorization (IDOR)"
    per_endpoint = True
    min_profile = "standard"

    def run_endpoint(self, ctx: CheckContext, ep: Endpoint) -> list:
        if ep.method not in ("GET",):     # solo lectura, no destructivo
            return []
        id_params = _path_id_params(ep)
        if not id_params:
            return []
        identities = ctx.cfg.identities
        out = []

        # Caso fuerte: dos identidades con objetos propios declarados
        if len(identities) >= 2:
            owner, attacker = identities[0], identities[1]
            values = {p: owner.owned_ids.get(p) for p in id_params}
            if all(v is not None for v in values.values()):
                path = _build_path(ep.path, values)
                # 1) el dueño puede acceder
                base = self._status(ctx, ep, path, owner.headers)
                # 2) el atacante NO debería
                atk = self._status(ctx, ep, path, attacker.headers)
                if base and base < 400 and atk and atk < 400:
                    out.append(Finding(
                        "BOLA-CROSS-USER",
                        "Acceso a objeto de otro usuario (IDOR/BOLA)",
                        Severity.CRITICAL, OwaspApi.API1, ep.label,
                        f"La identidad '{attacker.name}' accede a un objeto propiedad de "
                        f"'{owner.name}'.",
                        f"{owner.name}->{base}, {attacker.name}->{atk} sobre {path}",
                        "Verifica en cada petición que el objeto pertenece al sujeto "
                        "autenticado (autorización a nivel de objeto), no solo que el token "
                        "es válido.", confidence="Confirmed",
                        references=["https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/"]))
                    return out
                elif base and base < 400 and atk in (401, 403, 404):
                    out.append(Finding(
                        "BOLA-OK", "Autorización a nivel de objeto correcta", Severity.INFO,
                        OwaspApi.API1, ep.label, "El cruce de usuarios se bloquea.",
                        f"{owner.name}->{base}, {attacker.name}->{atk}", "—",
                        confidence="Confirmed", passed=True))
                    return out

        # Caso tentativo: enumeración de IDs vecinos con una sola identidad
        if ctx.cfg.profile == "aggressive" and identities:
            ident = identities[0]
            for probe in ("1", "2", "9999999"):
                vals = {p: probe for p in id_params}
                path = _build_path(ep.path, vals)
                code = self._status(ctx, ep, path, ident.headers)
                if code and code < 300:
                    out.append(Finding(
                        "BOLA-ENUM", "Posible enumeración de objetos (revisión manual)",
                        Severity.MEDIUM, OwaspApi.API1, ep.label,
                        "IDs secuenciales devuelven 2xx; verifica manualmente si pertenecen "
                        "al usuario autenticado.",
                        f"ID {probe} -> {code}",
                        "Usa identificadores no predecibles (UUID) y valida la propiedad del "
                        "objeto.", confidence="Tentative"))
                    break
        return out

    def _status(self, ctx, ep, path, headers):
        try:
            return ctx.client.request(ep.method, path, headers=headers).status_code
        except Exception:
            return None


class BflaCheck(BaseCheck):
    id = "BFLA"
    name = "Broken Function Level Authorization"
    per_endpoint = True
    min_profile = "standard"

    # Rutas que suelen requerir privilegios administrativos
    _ADMIN_HINTS = ("admin", "internal", "manage", "config", "users", "roles", "system")

    def run_endpoint(self, ctx: CheckContext, ep: Endpoint) -> list:
        if ep.method not in ("GET",):
            return []
        low = ep.path.lower()
        if not any(h in low for h in self._ADMIN_HINTS):
            return []
        identities = ctx.cfg.identities
        if len(identities) < 2:
            return []
        # Suponemos identities[1] = usuario de menor privilegio
        low_priv = identities[1]
        from ..spec import sample_path
        try:
            code = ctx.client.request(ep.method, sample_path(ep),
                                      headers=low_priv.headers).status_code
        except Exception:
            return []
        if code < 400:
            return [Finding(
                "BFLA-PRIV", "Función privilegiada accesible por usuario de bajo privilegio",
                Severity.HIGH, OwaspApi.API5, ep.label,
                f"La identidad '{low_priv.name}' accede a una ruta de aspecto administrativo.",
                f"{low_priv.name} -> {code}",
                "Aplica control de acceso por rol/función en el servidor para cada operación.",
                confidence="Firm",
                references=["https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/"])]
        return []
