"""Infraestructura común para las comprobaciones (checks)."""
from __future__ import annotations

from dataclasses import dataclass

from ..config import ScanConfig
from ..http_client import HttpClient
from ..models import Endpoint, Finding


@dataclass
class CheckContext:
    cfg: ScanConfig
    client: HttpClient
    endpoints: list
    spec_info: dict


class BaseCheck:
    """Toda comprobación hereda de aquí.

    - `id` y `name` identifican el módulo.
    - `per_endpoint` indica si se ejecuta por cada endpoint o una sola vez.
    - `min_profile` controla en qué perfil se activa (safe<standard<aggressive).
    """
    id = "BASE"
    name = "Base"
    per_endpoint = False
    min_profile = "safe"

    _PROFILE_RANK = {"safe": 0, "standard": 1, "aggressive": 2}

    def enabled_for(self, profile: str) -> bool:
        return self._PROFILE_RANK[profile] >= self._PROFILE_RANK[self.min_profile]

    def run_global(self, ctx: CheckContext) -> list:
        return []

    def run_endpoint(self, ctx: CheckContext, ep: Endpoint) -> list:
        return []
