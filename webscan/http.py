"""Client HTTP limité en débit et restreint au périmètre de la cible."""
from __future__ import annotations

import threading
import time
from urllib.parse import urljoin, urlparse

import requests
import urllib3

from . import __version__

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

USER_AGENT = f"WebScan/{__version__} (authorized non-destructive security assessment)"


def read_tolerant(resp: requests.Response, limit: int) -> bytes:
    """Lit le corps en gardant ce qui a été reçu même si le serveur coupe la connexion
    (réponse sans Content-Length suivie d'une fermeture TLS brutale). iter_content perdrait le dernier bloc."""
    chunks, size = [], 0
    try:
        while size < limit:
            chunk = resp.raw.read1(65536, decode_content=True)
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
    except (requests.exceptions.RequestException, urllib3.exceptions.HTTPError, OSError):
        pass
    return b"".join(chunks)


class OutOfScopeError(Exception):
    pass


class BudgetExceeded(Exception):
    pass


class ScanClient:
    def __init__(self, base_url: str, rate: float = 5.0, timeout: float = 10.0,
                 max_requests: int = 1500, extra_headers: dict | None = None):
        parsed = urlparse(base_url)
        self.base_url = base_url.rstrip("/")
        self.host = parsed.hostname or ""
        self.min_interval = 1.0 / rate if rate > 0 else 0.0
        self.timeout = timeout
        self.max_requests = max_requests
        self.count = 0
        self.on_request = None  # suivi en direct : (méthode, url, code HTTP)
        self._last = 0.0
        self._lock = threading.Lock()
        self.session = requests.Session()
        self.session.headers["User-Agent"] = USER_AGENT
        if extra_headers:
            self.session.headers.update(extra_headers)

    def in_scope(self, url: str) -> bool:
        return (urlparse(url).hostname or "").lower() == self.host.lower()

    def _throttle(self) -> None:
        with self._lock:
            if self.count >= self.max_requests:
                raise BudgetExceeded(f"Budget de {self.max_requests} requêtes atteint")
            wait = self._last + self.min_interval - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            self._last = time.monotonic()
            self.count += 1

    def request(self, method: str, url: str, **kwargs) -> requests.Response:
        """Requête limitée en débit. Les redirections ne sont suivies que si elles restent sur l'hôte cible."""
        follow = kwargs.pop("allow_redirects", True)
        history = []
        for _ in range(6):
            resp = self._send(method, url, **kwargs)
            loc = resp.headers.get("Location")
            if not (follow and resp.is_redirect and loc):
                break
            nxt = urljoin(resp.url, loc)
            if not self.in_scope(nxt):
                break  # on ne sort jamais du périmètre autorisé
            history.append(resp)
            url, method = nxt, ("GET" if resp.status_code in (301, 302, 303) else method)
        resp.history = history + list(resp.history)
        return resp

    def _send(self, method: str, url: str, **kwargs) -> requests.Response:
        if not self.in_scope(url):
            raise OutOfScopeError(url)
        self._throttle()
        kwargs.setdefault("timeout", self.timeout)
        kwargs.setdefault("verify", False)  # la config TLS est auditée séparément
        if kwargs.get("stream"):
            resp = self.session.request(method, url, allow_redirects=False, **kwargs)
        else:
            kwargs.pop("stream", None)
            resp = self.session.request(method, url, allow_redirects=False, stream=True, **kwargs)
            resp._content = read_tolerant(resp, 5_000_000)
            resp._content_consumed = True
            resp.close()
        if self.on_request:
            self.on_request(method, url, resp.status_code)
        # Si le serveur signale une surcharge, on ralentit fortement.
        if resp.status_code in (429, 503):
            retry = resp.headers.get("Retry-After", "")
            delay = float(retry) if retry.isdigit() else 5.0
            time.sleep(min(delay, 30.0))
            self.min_interval = max(self.min_interval * 2, 1.0)
        return resp

    def get(self, url: str, **kwargs) -> requests.Response:
        return self.request("GET", url, **kwargs)
