"""Carga y validación de configuración del escaneo."""
from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from urllib.parse import urlparse

try:
    import yaml
except ImportError:
    yaml = None


@dataclass
class Identity:
    """Una identidad/credencial para pruebas de control de acceso."""
    name: str
    headers: dict = field(default_factory=dict)
    # IDs de objetos que ESTA identidad posee, por nombre de parámetro de ruta.
    owned_ids: dict = field(default_factory=dict)


@dataclass
class ScanConfig:
    base_url: str
    spec_path: str
    identities: list = field(default_factory=list)
    profile: str = "safe"             # "safe" | "standard" | "aggressive"
    timeout: float = 15.0
    max_concurrency: int = 4
    rate_limit_rps: float = 10.0      # peticiones por segundo (tope global)
    allowed_hosts: list = field(default_factory=list)
    skip_destructive: bool = True     # no ejecutar DELETE/PUT con efecto real
    authorized: bool = False          # debe ser True para ejecutar
    # Integraciones externas
    zap_url: str = ""
    run_nuclei: bool = False
    run_schemathesis: bool = False
    # Gating CI/CD: severidad mínima que hace fallar el build
    fail_on: str = "HIGH"

    @property
    def primary_identity(self):
        return self.identities[0] if self.identities else None

    def host(self) -> str:
        return urlparse(self.base_url).hostname or ""


def load_config(path: str) -> ScanConfig:
    if yaml is None:
        print("Falta PyYAML. Instala: pip install pyyaml", file=sys.stderr)
        sys.exit(2)
    with open(path, "r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh) or {}

    identities = []
    for item in raw.get("identities", []):
        identities.append(Identity(
            name=item.get("name", "default"),
            headers=item.get("headers", {}) or {},
            owned_ids=item.get("owned_ids", {}) or {},
        ))

    cfg = ScanConfig(
        base_url=raw["base_url"].rstrip("/"),
        spec_path=raw.get("spec_path", raw.get("spec", "")),
        identities=identities,
        profile=raw.get("profile", "safe"),
        timeout=float(raw.get("timeout", 15.0)),
        max_concurrency=int(raw.get("max_concurrency", 4)),
        rate_limit_rps=float(raw.get("rate_limit_rps", 10.0)),
        allowed_hosts=raw.get("allowed_hosts", []) or [],
        skip_destructive=bool(raw.get("skip_destructive", True)),
        authorized=bool(raw.get("authorized", False)),
        zap_url=raw.get("zap_url", "") or "",
        run_nuclei=bool(raw.get("run_nuclei", False)),
        run_schemathesis=bool(raw.get("run_schemathesis", False)),
        fail_on=raw.get("fail_on", "HIGH").upper(),
    )

    # Resolver variables de entorno en headers (p.ej. "${API_TOKEN}")
    for ident in cfg.identities:
        for k, v in list(ident.headers.items()):
            if isinstance(v, str) and v.startswith("${") and v.endswith("}"):
                ident.headers[k] = os.environ.get(v[2:-1], "")

    if not cfg.allowed_hosts:
        cfg.allowed_hosts = [cfg.host()]
    return cfg


def validate_authorization(cfg: ScanConfig) -> None:
    """Salvaguarda: exige autorización explícita y alcance restringido."""
    if not cfg.authorized:
        print(
            "\n[ABORTADO] El campo 'authorized' debe ser true en la configuración.\n"
            "Esta herramienta envía tráfico de prueba (incluidas sondas de\n"
            "inyección y control de acceso). Ejecútala SOLO contra APIs propias\n"
            "o con autorización por escrito.\n",
            file=sys.stderr,
        )
        sys.exit(3)
    host = cfg.host()
    if host not in cfg.allowed_hosts:
        print(f"[ABORTADO] El host '{host}' no está en allowed_hosts.", file=sys.stderr)
        sys.exit(3)
