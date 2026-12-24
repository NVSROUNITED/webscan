"""Orchestration du scan."""
from __future__ import annotations

import datetime as dt
import time
import traceback
from urllib.parse import urlparse

from . import __version__, external
from .checks import (access, aggressive, api, auth, cookies, cors, csrf, deserialize, exposure, fingerprint,
                     headers, injection, misc, ports, server, ssrf, tls, traversal)
from .context import ScanContext
from .crawler import crawl, parse_html
from .http import BudgetExceeded, ScanClient
from .enrich import enrich
from .models import SEVERITIES, Finding, score

PROFILES = {
    # Passif : page d'accueil uniquement, aucun test actif (pour un site dont vous n'êtes pas propriétaire, en signalement responsable)
    "passive": ["headers", "tls", "cookies", "cors", "server", "fingerprint"],
    "quick": ["headers", "tls", "cookies", "cors", "server"],
    "standard": ["headers", "tls", "cookies", "cors", "server", "exposure", "fingerprint", "ports", "misc"],
    "full": ["headers", "tls", "cookies", "cors", "server", "exposure", "fingerprint", "ports", "misc", "injection", "ssrf"],
    # Pentest : tout « full » + modules orientés web applicatif (CSRF, traversée, API, désérialisation,
    # authentification/JWT, IDOR). Le module « aggressive » ne s'exécute qu'avec l'option --aggressive.
    "pentest": ["headers", "tls", "cookies", "cors", "server", "exposure", "fingerprint", "ports", "misc",
                "injection", "ssrf", "csrf", "traversal", "api", "deserialize", "auth", "access", "aggressive"],
}
MODULES = {"headers": headers, "tls": tls, "cookies": cookies, "cors": cors, "exposure": exposure,
           "fingerprint": fingerprint, "ports": ports, "misc": misc, "injection": injection,
           "server": server, "ssrf": ssrf, "csrf": csrf, "traversal": traversal, "api": api,
           "deserialize": deserialize, "auth": auth, "access": access, "aggressive": aggressive}
MODULE_LABELS = {"headers": "En-têtes de sécurité", "tls": "TLS / certificat", "cookies": "Cookies", "cors": "CORS",
                 "exposure": "Fichiers exposés", "fingerprint": "Technologies et CVE", "ports": "Ports",
                 "misc": "Configuration", "injection": "Injections (XSS, SQLi, redirection)",
                 "server": "Serveur web et version (CVE)", "ssrf": "SSRF",
                 "csrf": "CSRF", "traversal": "Traversée de répertoire / LFI",
                 "api": "API (Swagger, GraphQL, Actuator)", "deserialize": "Désérialisation / secrets",
                 "auth": "Authentification / session (JWT)", "access": "Contrôle d'accès (IDOR)",
                 "aggressive": "Injections avancées (agressif)"}


def normalize_target(target: str) -> str:
    target = target.strip()
    if "://" not in target:
        target = "https://" + target
    p = urlparse(target)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError(f"Cible invalide : {target}")
    return f"{p.scheme}://{p.netloc}{p.path or '/'}"


def run_scan(target: str, authorization: dict, profile: str = "full", rate: float = 5.0, max_pages: int = 30,
             tools: list[str] | None = None, options: dict | None = None, log=print, progress=None) -> dict:
    if not authorization or not authorization.get("confirmed"):
        raise PermissionError("Le scan exige de confirmer que vous êtes autorisé à tester cette cible.")
    target = normalize_target(target)
    options = dict(options or {}, rate=rate)
    if profile == "passive":
        options["passive"] = True
        tools = []  # aucun outil actif en mode passif
    client = ScanClient(target, rate=rate, timeout=float(options.get("timeout", 10)),
                        max_requests=int(options.get("max_requests", 1500)),
                        extra_headers=options.get("headers"))
    ctx = ScanContext(target=target, client=client, options=options, log=log)
    started = dt.datetime.now(dt.timezone.utc)
    t0 = time.monotonic()
    findings: list[Finding] = []
    errors: list[str] = []
    modules = PROFILES.get(profile, PROFILES["full"])
    tools = tools or []
    steps = 1 + (1 if "injection" in modules or "cookies" in modules else 0) + len(modules) + len(tools)
    done = 0

    def step(msg):
        nonlocal done
        done += 1
        log(msg)
        if progress:
            progress(done, steps, msg)

    step(f"Connexion à {target}")
    try:
        ctx.home = client.get(target)
        ctx.home.webscan_parsed = parse_html(ctx.home.text) if "html" in ctx.home.headers.get("Content-Type", "") else None
        log(f"  HTTP {ctx.home.status_code}, {len(ctx.home.content)} octets, URL finale {ctx.home.url}")
    except Exception as exc:
        errors.append(f"Page d'accueil inaccessible : {exc}")
        log(f"  ERREUR : {exc}")

    if ctx.home is not None and profile != "passive" and (profile == "full" or "cookies" in modules):
        step("Exploration du site")
        try:
            crawl(ctx, max_pages=max_pages if profile != "quick" else 1)
        except BudgetExceeded as exc:
            errors.append(str(exc))

    avail = external.available()

    def run_tool(tool):
        step(f"Outil externe : {tool}")
        if not avail.get(tool):
            ctx.tool_runs.append({"tool": tool, "status": "non installé"})
            log(f"  {tool} n'est pas installé, ignoré (webscan install-tools)")
            return
        try:
            res = external.RUNNERS[tool](ctx)
            findings.extend(res)
            ctx.tool_runs.append({"tool": tool, "status": f"{len(res)} résultat(s)"})
            log(f"  {len(res)} résultat(s)")
        except Exception as exc:
            ctx.tool_runs.append({"tool": tool, "status": f"erreur : {exc}"})
            errors.append(f"{tool} : {exc}")

    if "nmap" in tools:  # en premier : ses versions de services alimentent le module « serveur »
        run_tool("nmap")

    for name in modules:
        step(f"Module : {MODULE_LABELS[name]}")
        try:
            res = MODULES[name].run(ctx)
            findings.extend(res)
            log(f"  {len([f for f in res if f.severity != 'info'])} problème(s)")
        except BudgetExceeded as exc:
            errors.append(f"{name} : {exc}")
            log(f"  {exc}")
            break
        except Exception as exc:
            errors.append(f"{name} : {exc}")
            log(f"  ERREUR dans {name} : {exc}\n{traceback.format_exc(limit=2)}")

    for tool in tools:
        if tool != "nmap":
            run_tool(tool)

    enrich(findings, target)
    findings.sort(key=lambda f: (SEVERITIES.index(f.severity), f.category, f.title))
    value, grade = score(findings)
    counts = {s: sum(1 for f in findings if f.severity == s) for s in SEVERITIES}
    return {
        "tool": "WebScan", "version": __version__, "target": target, "host": ctx.host, "profile": profile,
        "started": started.isoformat(timespec="seconds"),
        "duration_s": round(time.monotonic() - t0, 1), "requests": client.count,
        "authorization": authorization, "score": value, "grade": grade, "counts": counts,
        "modules": [MODULE_LABELS[m] for m in modules], "tools": ctx.tool_runs,
        "technologies": ctx.technologies, "server": ctx.server_info, "pages": list(ctx.pages)[:100],
        "errors": errors, "findings": [f.to_dict() for f in findings],
    }
