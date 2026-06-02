"""Modelos de dominio: severidades, categorías OWASP API Top 10 y hallazgos."""
from __future__ import annotations

import enum
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Optional


class Severity(enum.Enum):
    """Severidad alineada con una escala tipo CVSS cualitativa."""
    CRITICAL = ("CRITICAL", 9.5, 5)
    HIGH = ("HIGH", 7.5, 4)
    MEDIUM = ("MEDIUM", 5.0, 3)
    LOW = ("LOW", 3.0, 2)
    INFO = ("INFO", 0.0, 1)

    def __init__(self, label: str, base_score: float, weight: int):
        self.label = label
        self.base_score = base_score
        self.weight = weight

    @property
    def rank(self) -> int:
        # Menor = más grave (para ordenación)
        return {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}[self.label]


class OwaspApi(enum.Enum):
    """OWASP API Security Top 10 (2023)."""
    API1 = ("API1:2023", "Broken Object Level Authorization (BOLA/IDOR)")
    API2 = ("API2:2023", "Broken Authentication")
    API3 = ("API3:2023", "Broken Object Property Level Authorization")
    API4 = ("API4:2023", "Unrestricted Resource Consumption")
    API5 = ("API5:2023", "Broken Function Level Authorization (BFLA)")
    API6 = ("API6:2023", "Unrestricted Access to Sensitive Business Flows")
    API7 = ("API7:2023", "Server Side Request Forgery")
    API8 = ("API8:2023", "Security Misconfiguration")
    API9 = ("API9:2023", "Improper Inventory Management")
    API10 = ("API10:2023", "Unsafe Consumption of APIs")
    NONE = ("—", "General / Resiliencia")

    def __init__(self, code: str, title: str):
        self.code = code
        self.title = title


@dataclass
class Finding:
    """Un hallazgo de la auditoría."""
    check_id: str                 # identificador estable (p.ej. "TLS-EXPIRED")
    title: str
    severity: Severity
    owasp: OwaspApi
    endpoint: str                 # "GET /users/{id}" o el host
    description: str              # qué se observó
    evidence: str                 # evidencia concreta (recortada)
    remediation: str              # cómo arreglarlo
    confidence: str = "Firm"      # "Confirmed" | "Firm" | "Tentative"
    references: list = field(default_factory=list)
    passed: bool = False          # True => la comprobación pasó sin problema

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.label
        d["owasp"] = {"code": self.owasp.code, "title": self.owasp.title}
        return d


@dataclass
class Endpoint:
    method: str
    path: str
    parameters: list = field(default_factory=list)   # parámetros del spec
    request_body_props: list = field(default_factory=list)
    security: list = field(default_factory=list)     # esquemas de seguridad declarados

    @property
    def label(self) -> str:
        return f"{self.method} {self.path}"


@dataclass
class ScanMetadata:
    target: str
    tool_version: str
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    finished_at: Optional[datetime] = None
    endpoints_scanned: int = 0
    requests_sent: int = 0
    profile: str = "safe"

    @property
    def duration_seconds(self) -> float:
        if not self.finished_at:
            return 0.0
        return (self.finished_at - self.started_at).total_seconds()


def risk_score(findings: list) -> tuple:
    """Devuelve (puntuacion_0_100, grado) ponderando hallazgos abiertos."""
    open_findings = [f for f in findings if not f.passed and f.severity != Severity.INFO]
    if not open_findings:
        return 0.0, "A"
    weights = {Severity.CRITICAL: 40, Severity.HIGH: 18,
               Severity.MEDIUM: 7, Severity.LOW: 2}
    raw = sum(weights.get(f.severity, 0) for f in open_findings)
    score = min(100.0, raw)
    if score >= 70:
        grade = "F"
    elif score >= 45:
        grade = "D"
    elif score >= 25:
        grade = "C"
    elif score >= 10:
        grade = "B"
    else:
        grade = "A"
    return round(score, 1), grade
