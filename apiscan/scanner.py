"""Orquestador del escaneo: coordina checks, concurrencia e integraciones."""
from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor, as_completed

from .checks import ALL_CHECKS
from .checks.base import CheckContext
from .config import ScanConfig
from .http_client import HttpClient, RateLimiter
from .integrations import run_zap_baseline, run_nuclei, run_schemathesis
from .models import ScanMetadata
from .spec import load_endpoints

VERSION = "1.0.0"
USER_AGENT = f"apiscan/{VERSION} (pre-deploy security gate; authorized use only)"

log = logging.getLogger("apiscan")


class Scanner:
    def __init__(self, cfg: ScanConfig):
        self.cfg = cfg
        self.rl = RateLimiter(cfg.rate_limit_rps)
        self.client = HttpClient(cfg.base_url, cfg.timeout, self.rl,
                                 cfg.allowed_hosts, USER_AGENT)

    def run(self):
        endpoints, spec_info = load_endpoints(self.cfg.spec_path)
        log.info("Spec: %s v%s — %d endpoints",
                 spec_info["title"], spec_info["version"], len(endpoints))

        meta = ScanMetadata(target=self.cfg.base_url, tool_version=VERSION,
                            profile=self.cfg.profile, endpoints_scanned=len(endpoints))
        ctx = CheckContext(self.cfg, self.client, endpoints, spec_info)

        active = [c for c in ALL_CHECKS if c.enabled_for(self.cfg.profile)]
        log.info("Comprobaciones activas (perfil '%s'): %s",
                 self.cfg.profile, ", ".join(c.id for c in active))

        findings = []

        # 1) Checks globales (TLS, rate limit) — secuenciales
        for check in active:
            if not check.per_endpoint:
                try:
                    findings.extend(check.run_global(ctx))
                except Exception as e:
                    log.warning("Check %s falló: %s", check.id, e)

        # 2) Checks por endpoint — concurrentes con tope
        endpoint_checks = [c for c in active if c.per_endpoint]

        def scan_endpoint(ep):
            local = []
            for check in endpoint_checks:
                try:
                    local.extend(check.run_endpoint(ctx, ep))
                except Exception as e:
                    log.debug("Check %s en %s falló: %s", check.id, ep.label, e)
            return local

        with ThreadPoolExecutor(max_workers=self.cfg.max_concurrency) as pool:
            futures = {pool.submit(scan_endpoint, ep): ep for ep in endpoints}
            for fut in as_completed(futures):
                findings.extend(fut.result())

        # 3) Integraciones externas
        if self.cfg.zap_url:
            log.info("Consultando ZAP en %s", self.cfg.zap_url)
            findings.extend(run_zap_baseline(self.cfg.zap_url, self.cfg.base_url))
        if self.cfg.run_nuclei:
            log.info("Ejecutando Nuclei…")
            findings.extend(run_nuclei(self.cfg.base_url))
        if self.cfg.run_schemathesis:
            log.info("Ejecutando Schemathesis…")
            findings.extend(run_schemathesis(self.cfg.spec_path, self.cfg.base_url))

        from datetime import datetime, timezone
        meta.finished_at = datetime.now(timezone.utc)
        meta.requests_sent = self.client.request_count
        return findings, meta, spec_info
