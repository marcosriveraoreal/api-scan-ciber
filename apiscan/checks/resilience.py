"""Consumo no restringido de recursos (API4) y resiliencia."""
from __future__ import annotations

import time

from .base import BaseCheck, CheckContext
from ..models import Endpoint, Finding, Severity, OwaspApi
from ..spec import sample_path


class RateLimitCheck(BaseCheck):
    id = "RATE-LIMIT"
    name = "Rate limiting"
    per_endpoint = False
    min_profile = "standard"

    def run_global(self, ctx: CheckContext) -> list:
        if not ctx.endpoints:
            return []
        ep = next((e for e in ctx.endpoints if e.method == "GET"), ctx.endpoints[0])
        ident = ctx.cfg.primary_identity
        headers = ident.headers if ident else {}
        path = sample_path(ep)
        burst = 30
        saw_429 = False
        has_headers = False
        for _ in range(burst):
            try:
                r = ctx.client.request(ep.method, path, headers=headers)
            except Exception:
                break
            if any(h.lower() in (k.lower() for k in r.headers)
                   for h in ("x-ratelimit-limit", "ratelimit-limit", "retry-after")):
                has_headers = True
            if r.status_code == 429:
                saw_429 = True
                break
        if saw_429:
            return [Finding(
                "RATE-OK", "Rate limiting activo", Severity.INFO, OwaspApi.API4, ep.label,
                "El servidor limita la tasa de peticiones.",
                f"429 dentro de {burst} peticiones.", "—",
                confidence="Confirmed", passed=True)]
        return [Finding(
            "RATE-NONE", "Sin rate limiting detectable", Severity.MEDIUM, OwaspApi.API4,
            ep.label,
            "No se observa limitación de tasa; expone a fuerza bruta, scraping y "
            "denegación de servicio por consumo.",
            f"{burst} peticiones rápidas sin 429"
            + ("; tampoco cabeceras RateLimit." if not has_headers else "."),
            "Implementa rate limiting por IP/usuario/clave y cabeceras RateLimit.",
            confidence="Firm",
            references=["https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/"])]


class MalformedPayloadCheck(BaseCheck):
    id = "MALFORMED"
    name = "Manejo de entrada malformada"
    per_endpoint = True
    min_profile = "standard"

    def run_endpoint(self, ctx: CheckContext, ep: Endpoint) -> list:
        if ep.method not in ("POST", "PUT", "PATCH"):
            return []
        ident = ctx.cfg.primary_identity
        headers = dict(ident.headers) if ident else {}
        headers["Content-Type"] = "application/json"
        try:
            r = ctx.client.request(ep.method, sample_path(ep),
                                   data='{"unterminated": ', headers=headers)
        except Exception as e:
            return [Finding(
                "MALFORMED-EXC", "Excepción ante JSON malformado", Severity.MEDIUM,
                OwaspApi.API8, ep.label, "La petición provoca una excepción no controlada.",
                str(e), "Valida y maneja el parseo de entrada devolviendo 400.")]
        if r.status_code >= 500:
            return [Finding(
                "MALFORMED-5XX", "Error 5xx ante JSON malformado", Severity.MEDIUM,
                OwaspApi.API8, ep.label,
                "Entrada inválida produce un error de servidor en lugar de 400.",
                f"HTTP {r.status_code}", "Devuelve 400 ante cuerpos no parseables; "
                "no dejes que la excepción llegue al servidor.", confidence="Firm")]
        return []


class LargePayloadCheck(BaseCheck):
    id = "LARGE-BODY"
    name = "Límite de tamaño de cuerpo"
    per_endpoint = True
    min_profile = "aggressive"

    def run_endpoint(self, ctx: CheckContext, ep: Endpoint) -> list:
        if ep.method not in ("POST", "PUT", "PATCH"):
            return []
        if ctx.cfg.skip_destructive and ep.method in ("PUT", "PATCH"):
            return []
        ident = ctx.cfg.primary_identity
        headers = dict(ident.headers) if ident else {}
        headers["Content-Type"] = "application/json"
        big = '{"data": "' + "A" * (1024 * 1024) + '"}'   # ~1 MB
        try:
            t0 = time.time()
            r = ctx.client.request(ep.method, sample_path(ep), data=big,
                                   headers=headers, timeout=ctx.cfg.timeout * 2)
            elapsed = time.time() - t0
        except Exception:
            return []
        if r.status_code not in (413, 400):
            sev = Severity.MEDIUM if r.status_code < 500 else Severity.HIGH
            return [Finding(
                "LARGE-BODY-ACCEPT", "Sin límite de tamaño de cuerpo", sev, OwaspApi.API4,
                ep.label,
                "El servidor procesa cuerpos de ~1 MB sin rechazarlos (esperado 413).",
                f"HTTP {r.status_code} en {elapsed:.2f}s",
                "Define un límite máximo de tamaño de petición (413 Payload Too Large).",
                confidence="Firm")]
        return []
