"""Integraciones opcionales con herramientas externas estándar de la industria."""
from __future__ import annotations

import json
import shutil
import subprocess

import requests

from .models import Finding, Severity, OwaspApi


def run_zap_baseline(zap_url: str, target: str) -> list:
    """Consulta alertas de un ZAP ya en ejecución (modo daemon, API habilitada)."""
    out = []
    try:
        resp = requests.get(f"{zap_url.rstrip('/')}/JSON/core/view/alerts/",
                            params={"baseurl": target}, timeout=30)
        alerts = resp.json().get("alerts", [])
    except Exception as e:
        return [Finding("ZAP-ERROR", "No se pudo consultar ZAP", Severity.INFO,
                        OwaspApi.NONE, target, "Integración ZAP no disponible.", str(e),
                        "Verifica que ZAP corre en modo daemon con la API habilitada.",
                        passed=True)]
    sev_map = {"High": Severity.HIGH, "Medium": Severity.MEDIUM,
               "Low": Severity.LOW, "Informational": Severity.INFO}
    for a in alerts:
        out.append(Finding(
            f"ZAP-{a.get('pluginId', '0')}", f"[ZAP] {a.get('alert', 'Alerta')}",
            sev_map.get(a.get("risk", "Low"), Severity.LOW), OwaspApi.API8,
            a.get("url", target), a.get("description", "")[:500],
            f"Parámetro: {a.get('param', '-')}", a.get("solution", "")[:500],
            confidence=a.get("confidence", "Tentative")))
    return out


def run_nuclei(target: str) -> list:
    """Ejecuta Nuclei si está instalado (plantillas de mala config/CVEs)."""
    if not shutil.which("nuclei"):
        return [Finding("NUCLEI-NA", "Nuclei no instalado", Severity.INFO, OwaspApi.NONE,
                        target, "Integración opcional.", "—",
                        "Instala nuclei para escaneo por plantillas.", passed=True)]
    out = []
    try:
        proc = subprocess.run(
            ["nuclei", "-u", target, "-jsonl", "-silent", "-severity",
             "low,medium,high,critical"],
            capture_output=True, text=True, timeout=900)
        for line in proc.stdout.splitlines():
            try:
                d = json.loads(line)
            except json.JSONDecodeError:
                continue
            info = d.get("info", {})
            sev = {"critical": Severity.CRITICAL, "high": Severity.HIGH,
                   "medium": Severity.MEDIUM, "low": Severity.LOW}.get(
                       info.get("severity", "low"), Severity.LOW)
            out.append(Finding(
                f"NUCLEI-{d.get('template-id', '?')}",
                f"[Nuclei] {info.get('name', 'Hallazgo')}", sev, OwaspApi.API8,
                d.get("matched-at", target), info.get("description", "")[:500],
                d.get("matched-at", ""), "Revisa la plantilla de Nuclei asociada.",
                confidence="Firm"))
    except Exception as e:
        out.append(Finding("NUCLEI-ERR", "Error ejecutando Nuclei", Severity.INFO,
                           OwaspApi.NONE, target, "Fallo de integración.", str(e), "—",
                           passed=True))
    return out


def run_schemathesis(spec_path: str, base_url: str) -> list:
    """Fuzzing basado en el contrato OpenAPI con Schemathesis."""
    if not shutil.which("schemathesis") and not shutil.which("st"):
        return [Finding("ST-NA", "Schemathesis no instalado", Severity.INFO, OwaspApi.NONE,
                        base_url, "Integración opcional.", "—",
                        "pip install schemathesis", passed=True)]
    binary = "schemathesis" if shutil.which("schemathesis") else "st"
    try:
        proc = subprocess.run(
            [binary, "run", spec_path, "--url", base_url, "--checks", "all"],
            capture_output=True, text=True, timeout=900)
        ok = proc.returncode == 0
        return [Finding(
            "ST-RUN", "Schemathesis (fuzzing por contrato)",
            Severity.INFO if ok else Severity.HIGH, OwaspApi.API9, base_url,
            "Conformidad de la API con su contrato OpenAPI.",
            (proc.stdout or proc.stderr)[-1200:],
            "Corrige las desviaciones de contrato reportadas por Schemathesis.",
            confidence="Firm", passed=ok)]
    except Exception as e:
        return [Finding("ST-ERR", "Error ejecutando Schemathesis", Severity.INFO,
                        OwaspApi.NONE, base_url, "Fallo de integración.", str(e), "—",
                        passed=True)]
