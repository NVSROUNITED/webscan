"""Scan TCP « connect » léger des ports courants (pas de SYN scan, pas d'exploitation)."""
from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor

from ..models import Finding

CAT = "Ports et services"

PORTS = {
    21: ("FTP", "high"), 22: ("SSH", "info"), 23: ("Telnet", "high"), 25: ("SMTP", "info"),
    53: ("DNS", "info"), 80: ("HTTP", "info"), 110: ("POP3", "low"), 111: ("RPCbind", "medium"),
    135: ("MS-RPC", "medium"), 139: ("NetBIOS", "high"), 143: ("IMAP", "low"), 443: ("HTTPS", "info"),
    445: ("SMB", "high"), 465: ("SMTPS", "info"), 587: ("SMTP submission", "info"), 993: ("IMAPS", "info"),
    995: ("POP3S", "info"), 1433: ("MS SQL Server", "high"), 1521: ("Oracle DB", "high"),
    2049: ("NFS", "high"), 2375: ("API Docker non chiffrée", "critical"), 3000: ("Service de dev (Node/Grafana)", "low"),
    3306: ("MySQL/MariaDB", "high"), 3389: ("RDP", "high"), 5432: ("PostgreSQL", "high"),
    5601: ("Kibana", "medium"), 5900: ("VNC", "high"), 6379: ("Redis", "critical"), 8000: ("HTTP alternatif", "low"),
    8080: ("HTTP alternatif / proxy", "low"), 8443: ("HTTPS alternatif", "info"), 8888: ("HTTP alternatif / Jupyter", "medium"),
    9000: ("PHP-FPM / Portainer", "medium"), 9200: ("Elasticsearch", "critical"), 11211: ("Memcached", "high"),
    27017: ("MongoDB", "critical"),
}
EXPECTED = {80, 443}


def _probe(host: str, port: int, timeout: float) -> tuple[int, bool, str]:
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(1.0)
            banner = ""
            try:
                banner = s.recv(128).decode("latin-1", "replace").strip()
            except OSError:
                pass
            return port, True, banner
    except OSError:
        return port, False, ""


def run(ctx) -> list[Finding]:
    host = ctx.host
    timeout = float(ctx.options.get("port_timeout", 1.5))
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda p: _probe(host, p, timeout), PORTS))
    open_ports = [(p, b) for p, ok, b in results if ok]
    out: list[Finding] = []
    for port, banner in open_ports:
        name, sev = PORTS[port]
        if port in EXPECTED or port == ctx.port:
            continue
        out.append(Finding(f"PORT-{port}", f"Port {port} ouvert ({name})", sev, CAT,
                           f"Le service {name} est joignable depuis Internet sur le port {port}."
                           + (" Les services de base de données, de cache ou d'administration ne devraient jamais être exposés publiquement." if sev in ("high", "critical") else ""),
                           "Fermer le port au niveau du pare-feu ou le restreindre à des adresses IP de confiance / un VPN.",
                           evidence=f"Bannière : {banner}" if banner else ""))
    summary = ", ".join(f"{p}/{PORTS[p][0]}" for p, _ in open_ports) or "aucun"
    out.append(Finding("PORT-SUMMARY", "Ports ouverts détectés", "info", CAT,
                       f"{len(PORTS)} ports courants testés par connexion TCP.", evidence=f"Ouverts : {summary}"))
    return out
