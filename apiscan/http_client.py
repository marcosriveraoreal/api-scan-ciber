"""Cliente HTTP con control de tasa, conteo y restricción de alcance."""
from __future__ import annotations

import threading
import time
from urllib.parse import urlparse

import requests


class RateLimiter:
    """Limitador simple de tokens por segundo, seguro entre hilos."""
    def __init__(self, rps: float):
        self.min_interval = 1.0 / rps if rps > 0 else 0.0
        self._lock = threading.Lock()
        self._last = 0.0

    def wait(self):
        if self.min_interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            delta = now - self._last
            if delta < self.min_interval:
                time.sleep(self.min_interval - delta)
            self._last = time.monotonic()


class HttpClient:
    """Envoltura sobre requests con salvaguardas para escaneo."""

    def __init__(self, base_url: str, timeout: float, rate_limiter: RateLimiter,
                 allowed_hosts: list, user_agent: str):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.rl = rate_limiter
        self.allowed_hosts = set(allowed_hosts)
        self.session = requests.Session()
        self.session.headers["User-Agent"] = user_agent
        self.request_count = 0
        self._count_lock = threading.Lock()

    def _full_url(self, path: str) -> str:
        if path.startswith("http://") or path.startswith("https://"):
            return path
        return self.base_url + "/" + path.lstrip("/")

    def _in_scope(self, url: str) -> bool:
        host = urlparse(url).hostname
        return host in self.allowed_hosts

    def request(self, method: str, path: str, *, headers=None, json=None,
                data=None, params=None, timeout=None, allow_redirects=False):
        url = self._full_url(path)
        if not self._in_scope(url):
            raise PermissionError(f"Fuera de alcance: {url}")
        self.rl.wait()
        with self._count_lock:
            self.request_count += 1
        return self.session.request(
            method.upper(), url,
            headers=headers, json=json, data=data, params=params,
            timeout=timeout or self.timeout,
            allow_redirects=allow_redirects,
        )
