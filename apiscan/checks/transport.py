"""Transporte y configuración de seguridad: TLS, cabeceras, CORS, métodos HTTP."""
from __future__ import annotations

import socket
import ssl
from datetime import datetime
from urllib.parse import urlparse

from .base import BaseCheck, CheckContext
from ..models import Endpoint, Finding, Severity, OwaspApi
from ..spec import sample_path

_SEC_HEADERS = {
    "Strict-Transport-Security":
        ("HSTS ausente", Severity.MEDIUM,
         "Añade 'Strict-Transport-Security: max-age=31536000; includeSubDomains'."),
    "Content-Security-Policy":
        ("CSP ausente", Severity.LOW,
         "Define una Content-Security-Policy restrictiva."),
    "X-Content-Type-Options":
        ("X-Content-Type-Options ausente", Severity.LOW,
         "Añade 'X-Content-Type-Options: nosniff'."),
    "X-Frame-Options":
        ("X-Frame-Options ausente", Severity.LOW,
         "Añade 'X-Frame-Options: DENY' o usa CSP frame-ancestors."),
}


class TransportSecurityCheck(BaseCheck):
    id = "TLS"
    name = "Seguridad de transporte (TLS)"
    per_endpoint = False
    min_profile = "safe"

    def run_global(self, ctx: CheckContext) -> list:
        out = []
        parsed = urlparse(ctx.cfg.base_url)
        if parsed.scheme != "https":
            return [Finding(
                check_id="TLS-NO-HTTPS",
                title="La API no usa HTTPS",
                severity=Severity.HIGH, owasp=OwaspApi.API8,
                endpoint=ctx.cfg.base_url,
                description="El tráfico viaja sin cifrar.",
                evidence=f"Esquema: {parsed.scheme}",
                remediation="Sirve la API exclusivamente sobre TLS y redirige HTTP->HTTPS.",
                references=["https://owasp.org/API-Security/editions/2023/en/0xa8-security-misconfiguration/"],
            )]
        host = parsed.hostname
        port = parsed.port or 443
        try:
            sslctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=ctx.cfg.timeout) as s:
                with sslctx.wrap_socket(s, server_hostname=host) as ss:
                    cert = ss.getpeercert()
                    version = ss.version()
            exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
            days = (exp - datetime.utcnow()).days
            if days < 0:
                out.append(Finding(
                    "TLS-EXPIRED", "Certificado TLS expirado", Severity.CRITICAL,
                    OwaspApi.API8, host, "El certificado ya no es válido.",
                    f"Expiró hace {-days} días.",
                    "Renueva el certificado e implementa monitorización de caducidad.",
                    confidence="Confirmed"))
            elif days < 21:
                out.append(Finding(
                    "TLS-EXPIRING", "Certificado TLS próximo a expirar", Severity.MEDIUM,
                    OwaspApi.API8, host, "Riesgo de caída por caducidad.",
                    f"Expira en {days} días.", "Renueva y automatiza la rotación."))
            if version in ("TLSv1", "TLSv1.1"):
                out.append(Finding(
                    "TLS-WEAK-VERSION", f"Versión TLS obsoleta ({version})", Severity.HIGH,
                    OwaspApi.API8, host, "Protocolo TLS débil habilitado.",
                    f"Negociado {version}.", "Deshabilita TLS < 1.2; exige TLS 1.2/1.3.",
                    confidence="Confirmed"))
            if not out:
                out.append(Finding(
                    "TLS-OK", "TLS válido", Severity.INFO, OwaspApi.API8, host,
                    "Certificado y protocolo correctos.",
                    f"{version}, expira en {days} días.", "—",
                    confidence="Confirmed", passed=True))
        except Exception as e:
            out.append(Finding(
                "TLS-ERROR", "No se pudo validar TLS", Severity.MEDIUM, OwaspApi.API8,
                host, "Fallo al inspeccionar el certificado.", str(e),
                "Verifica la cadena de certificación manualmente."))
        return out


class SecurityHeadersCheck(BaseCheck):
    id = "HEADERS"
    name = "Cabeceras de seguridad"
    per_endpoint = True
    min_profile = "safe"

    def run_endpoint(self, ctx: CheckContext, ep: Endpoint) -> list:
        if ep.method not in ("GET", "HEAD"):
            return []
        out = []
        ident = ctx.cfg.primary_identity
        headers = ident.headers if ident else {}
        try:
            r = ctx.client.request(ep.method, sample_path(ep), headers=headers)
        except Exception:
            return []
        for header, (title, sev, fix) in _SEC_HEADERS.items():
            if header not in r.headers:
                out.append(Finding(
                    f"HDR-{header.upper()}", title, sev, OwaspApi.API8, ep.label,
                    f"Falta la cabecera {header}.", f"Respuesta {r.status_code} sin {header}.",
                    fix))
        server = r.headers.get("Server", "")
        if any(c.isdigit() for c in server):
            out.append(Finding(
                "HDR-SERVER-VERSION", "Cabecera Server revela versión", Severity.LOW,
                OwaspApi.API9, ep.label, "Exposición de software/versión.",
                f"Server: {server}", "Oculta o normaliza la cabecera Server."))
        return out


class CorsCheck(BaseCheck):
    id = "CORS"
    name = "Configuración CORS"
    per_endpoint = True
    min_profile = "safe"

    def run_endpoint(self, ctx: CheckContext, ep: Endpoint) -> list:
        if ep.method not in ("GET", "POST"):
            return []
        evil = "https://evil.example.com"
        ident = ctx.cfg.primary_identity
        headers = dict(ident.headers) if ident else {}
        headers["Origin"] = evil
        try:
            r = ctx.client.request(ep.method, sample_path(ep), headers=headers)
        except Exception:
            return []
        acao = r.headers.get("Access-Control-Allow-Origin", "")
        acac = r.headers.get("Access-Control-Allow-Credentials", "")
        out = []
        if acao == evil and acac.lower() == "true":
            out.append(Finding(
                "CORS-REFLECT-CREDS", "CORS refleja Origin con credenciales", Severity.HIGH,
                OwaspApi.API8, ep.label,
                "El servidor refleja cualquier Origin y permite credenciales: "
                "permite robo de datos autenticados entre sitios.",
                f"ACAO: {acao} / ACAC: {acac}",
                "No reflejes el Origin; usa una allowlist y evita "
                "Allow-Credentials con Origin '*' o reflejado.",
                confidence="Confirmed"))
        elif acao == "*" and acac.lower() == "true":
            out.append(Finding(
                "CORS-WILDCARD-CREDS", "CORS wildcard con credenciales", Severity.HIGH,
                OwaspApi.API8, ep.label, "Combinación insegura de CORS.",
                f"ACAO: * / ACAC: {acac}",
                "No combines '*' con Allow-Credentials.", confidence="Confirmed"))
        return out


class HttpMethodsCheck(BaseCheck):
    id = "METHODS"
    name = "Métodos HTTP peligrosos"
    per_endpoint = True
    min_profile = "standard"

    def run_endpoint(self, ctx: CheckContext, ep: Endpoint) -> list:
        # Solo una vez por ruta (en el método declarado), probamos TRACE/OPTIONS
        out = []
        ident = ctx.cfg.primary_identity
        headers = ident.headers if ident else {}
        try:
            r = ctx.client.request("OPTIONS", sample_path(ep), headers=headers)
            allow = r.headers.get("Allow", "")
            if "TRACE" in allow.upper():
                out.append(Finding(
                    "HTTP-TRACE", "Método TRACE habilitado", Severity.MEDIUM,
                    OwaspApi.API8, ep.label, "TRACE puede habilitar Cross-Site Tracing.",
                    f"Allow: {allow}", "Deshabilita TRACE en el servidor web.",
                    confidence="Confirmed"))
        except Exception:
            pass
        return out
