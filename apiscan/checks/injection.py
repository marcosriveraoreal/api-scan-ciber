"""Sondas de inyección NO destructivas (detección por firma de error).

Importante: estas sondas son deliberadamente benignas. NO ejecutan cargas
destructivas (no DROP, no time-based agresivo). Buscan firmas de error que
revelan que la entrada llega sin sanear a un motor SQL/NoSQL. Todo hallazgo se
marca como 'Tentative' y requiere verificación manual.
"""
from __future__ import annotations

from .base import BaseCheck, CheckContext
from ..models import Endpoint, Finding, Severity, OwaspApi
from ..spec import sample_path

# Firmas de error de bases de datos (indican entrada no saneada)
_SQL_ERRORS = [
    "you have an error in your sql syntax", "warning: mysql", "unclosed quotation mark",
    "quoted string not properly terminated", "sqlstate", "ora-01756", "ora-00933",
    "psqlexception", "psycopg2", "pg::syntaxerror", "sqlite3.operationalerror",
    "odbc sql server driver", "microsoft odbc", "syntax error at or near",
]
# Sondas benignas: una comilla y un operador booleano simple
_SQL_PROBES = ["'", "1'\"", "1 OR 1=1"]
_NOSQL_PROBES = ['{"$gt": ""}', "[$ne]=1"]


class InjectionCheck(BaseCheck):
    id = "INJECTION"
    name = "Inyección (SQL/NoSQL) — detección por error"
    per_endpoint = True
    min_profile = "aggressive"      # solo en el perfil más alto

    def run_endpoint(self, ctx: CheckContext, ep: Endpoint) -> list:
        if ep.method not in ("GET",):
            return []
        # Solo parámetros de query de tipo string
        query_params = [p for p in ep.parameters
                        if p.get("in") == "query"
                        and p.get("schema", {}).get("type", "string") == "string"]
        if not query_params:
            return []
        ident = ctx.cfg.primary_identity
        headers = ident.headers if ident else {}
        base_path = sample_path(ep)
        out = []
        for p in query_params:
            name = p.get("name")
            for probe in _SQL_PROBES:
                hit = self._probe(ctx, ep, base_path, {name: probe}, headers, _SQL_ERRORS)
                if hit:
                    out.append(Finding(
                        "INJ-SQL", "Posible inyección SQL (firma de error)", Severity.HIGH,
                        OwaspApi.API8, ep.label,
                        f"El parámetro '{name}' provoca un error de base de datos al inyectar "
                        "metacaracteres; indica entrada sin parametrizar.",
                        f"Parámetro '{name}', sonda {probe!r}, firma: '{hit}'",
                        "Usa consultas parametrizadas/ORM y valida/escapa la entrada. "
                        "Verifica manualmente y confirma con una herramienta dedicada.",
                        confidence="Tentative",
                        references=["https://owasp.org/Top10/A03_2021-Injection/"]))
                    break  # un hallazgo por parámetro basta
        return out

    def _probe(self, ctx, ep, path, params, headers, signatures):
        try:
            r = ctx.client.request(ep.method, path, params=params, headers=headers)
        except Exception:
            return None
        body = (r.text or "").lower()
        for sig in signatures:
            if sig in body:
                return sig
        return None


class ErrorDisclosureCheck(BaseCheck):
    id = "ERROR-LEAK"
    name = "Fuga de detalles internos en errores"
    per_endpoint = True
    min_profile = "safe"

    _LEAKS = ["traceback (most recent call last)", "stack trace", "at java.",
              "at org.springframework", "system.web", ".cs:line", "goroutine ",
              "stacktrace", "exception in thread"]

    def run_endpoint(self, ctx: CheckContext, ep: Endpoint) -> list:
        if ep.method not in ("GET", "POST"):
            return []
        ident = ctx.cfg.primary_identity
        headers = dict(ident.headers) if ident else {}
        # Forzamos un error con un sufijo inexistente y tipo inesperado
        path = sample_path(ep).rstrip("/") + "/%00zzz"
        try:
            r = ctx.client.request("GET", path, headers=headers)
        except Exception:
            return []
        body = (r.text or "")[:4000].lower()
        for leak in self._LEAKS:
            if leak in body:
                return [Finding(
                    "ERR-STACKTRACE", "Stack trace expuesto en respuesta de error",
                    Severity.MEDIUM, OwaspApi.API8, ep.label,
                    "El servidor devuelve trazas internas ante errores; filtra rutas, "
                    "versiones y lógica interna.",
                    f"Firma detectada: '{leak}' (HTTP {r.status_code})",
                    "Desactiva el modo debug en producción y devuelve errores genéricos.",
                    confidence="Firm")]
        return []
