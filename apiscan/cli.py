"""Interfaz de línea de comandos y gate de CI/CD."""
from __future__ import annotations

import argparse
import logging
import sys

from .config import load_config, validate_authorization
from .models import Severity, risk_score
from .reporting import write_json, write_sarif, write_junit
from .report_html import write_html
from .scanner import Scanner, VERSION

_SEV_BY_NAME = {s.label: s for s in Severity}


def _gate(findings, fail_on: str) -> int:
    """Devuelve el código de salida según la severidad mínima de fallo."""
    if fail_on == "NEVER":
        return 0
    threshold = _SEV_BY_NAME.get(fail_on, Severity.HIGH)
    blocking = [f for f in findings
                if not f.passed and f.severity.rank <= threshold.rank
                and f.severity != Severity.INFO]
    return 1 if blocking else 0


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="apiscan",
        description="Auditor de seguridad de APIs (OWASP API Top 10) para "
                    "ejecución previa al despliegue.")
    p.add_argument("-c", "--config", required=True, help="Ruta al YAML de configuración")
    p.add_argument("--out-dir", default="reports", help="Directorio de salida")
    p.add_argument("--name", default="api-security-report", help="Nombre base de los ficheros")
    p.add_argument("--fail-on", help="Override de severidad de gate "
                                     "(CRITICAL|HIGH|MEDIUM|LOW|NEVER)")
    p.add_argument("-v", "--verbose", action="store_true")
    p.add_argument("--version", action="version", version=f"apiscan {VERSION}")
    args = p.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s  %(levelname)-7s %(message)s", datefmt="%H:%M:%S")
    log = logging.getLogger("apiscan")

    cfg = load_config(args.config)
    if args.fail_on:
        cfg.fail_on = args.fail_on.upper()
    validate_authorization(cfg)

    log.info("Iniciando escaneo de %s (perfil: %s)", cfg.base_url, cfg.profile)
    scanner = Scanner(cfg)
    findings, meta, spec_info = scanner.run()

    import os
    os.makedirs(args.out_dir, exist_ok=True)
    base = os.path.join(args.out_dir, args.name)
    write_html(findings, meta, spec_info, base + ".html")
    write_json(findings, meta, spec_info, base + ".json")
    write_sarif(findings, meta, base + ".sarif")
    write_junit(findings, meta, base + ".junit.xml")

    score, grade = risk_score(findings)
    open_n = sum(1 for f in findings if not f.passed and f.severity != Severity.INFO)
    log.info("Escaneo completado: %d hallazgos | riesgo %s/100 (grado %s) | %d peticiones",
             open_n, score, grade, meta.requests_sent)
    log.info("Reportes en: %s.{html,json,sarif,junit.xml}", base)

    code = _gate(findings, cfg.fail_on)
    if code:
        log.error("GATE FALLIDO: hay hallazgos >= %s. Despliegue bloqueado.", cfg.fail_on)
    else:
        log.info("GATE OK: sin hallazgos por encima del umbral (%s).", cfg.fail_on)
    return code


if __name__ == "__main__":
    sys.exit(main())
