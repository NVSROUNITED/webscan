from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import urlparse

import requests

from .http import ScanClient


@dataclass
class ScanContext:
    target: str
    client: ScanClient
    options: dict = field(default_factory=dict)
    log: Callable[[str], None] = print
    home: requests.Response | None = None
    pages: dict[str, requests.Response] = field(default_factory=dict)
    visited: list[str] = field(default_factory=list)  # URL demandées (avant redirection)
    forms: list[dict] = field(default_factory=list)
    technologies: list[dict] = field(default_factory=list)
    tool_runs: list[dict] = field(default_factory=list)
    services: list[dict] = field(default_factory=list)  # résultats nmap -sV
    server_info: list[dict] = field(default_factory=list)

    @property
    def parsed(self):
        return urlparse(self.target)

    @property
    def host(self) -> str:
        return self.parsed.hostname or ""

    @property
    def is_https(self) -> bool:
        return self.parsed.scheme == "https"

    @property
    def port(self) -> int:
        return self.parsed.port or (443 if self.is_https else 80)
