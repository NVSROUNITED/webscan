"""Divers : méthodes HTTP, contenu mixte, formulaires, fuites d'erreurs."""
from __future__ import annotations

import re
import uuid
from urllib.parse import urljoin, urlparse

from ..models import Finding

CAT = "Configuration"

STACK_TRACES = [r"Traceback \(most recent call last\)", r"at [\w.$]+\([\w]+\.java:\d+\)", r"Stack trace:", r"<b>Fatal error</b>:",
                r"Whoops! There was an error", r"Exception in thread", r"System\.\w+Exception", r"DEBUG = True",
                r"Werkzeug Debugger", r"Django Version:", r"Laravel.*Exception"]


def run(ctx) -> list[Finding]:
    out: list[Finding] = []
    base = f"{ctx.parsed.scheme}://{ctx.parsed.netloc}"

    # Méthodes HTTP
    try:
        r = ctx.client.request("OPTIONS", ctx.target, allow_redirects=False)
        allow = (r.headers.get("Allow", "") + "," + r.headers.get("Access-Control-Allow-Methods", "")).upper()
        risky = [m for m in ("PUT", "DELETE", "TRACE", "CONNECT", "PROPFIND") if m in allow]
        if risky:
            out.append(Finding("CFG-METHODS", "Méthodes HTTP potentiellement dangereuses annoncées", "low", CAT,
                               f"Le serveur annonce : {', '.join(risky)}.",
                               "Désactiver les méthodes inutiles (TRACE, PUT, DELETE, WebDAV) au niveau du serveur web.",
                               evidence=f"Allow: {r.headers.get('Allow', '')}"))
    except Exception:
        pass
    try:
        r = ctx.client.request("TRACE", ctx.target, allow_redirects=False, headers={"X-WebScan-Trace": "1"})
        if r.status_code == 200 and "x-webscan-trace" in r.text.lower():
            out.append(Finding("CFG-TRACE", "Méthode TRACE activée", "low", CAT,
                               "TRACE renvoie la requête reçue ; combiné à d'autres failles, cela peut exposer des en-têtes sensibles (Cross-Site Tracing).",
                               "Désactiver TRACE (TraceEnable off sous Apache)."))
    except Exception:
        pass

    # Page d'erreur verbeuse
    try:
        r = ctx.client.get(f"{base}/{uuid.uuid4().hex}?id=%27", allow_redirects=False)
        for p in STACK_TRACES:
            m = re.search(p, r.text)
            if m:
                out.append(Finding("CFG-ERRORS", "Messages d'erreur détaillés / mode debug", "medium", CAT,
                                   "Les pages d'erreur révèlent des traces techniques (pile d'appels, chemins, versions) ou un mode debug actif.",
                                   "Désactiver le mode debug en production et afficher des pages d'erreur génériques.",
                                   evidence=r.text[max(0, m.start() - 100): m.end() + 200], url=r.url))
                break
    except Exception:
        pass

    mixed, insecure_forms, autocomplete = set(), [], []
    for url, resp in ctx.pages.items():
        parsed = getattr(resp, "webscan_parsed", None)
        if not parsed:
            continue
        if url.startswith("https://"):
            for src in parsed.scripts:
                if src.startswith("http://"):
                    mixed.add(src)
        for form in [f for f in ctx.forms if f.get("page") == url]:
            has_pw = any(i["type"] == "password" for i in form["inputs"])
            action = urljoin(url, form["action"] or url)
            if has_pw and (action.startswith("http://") or url.startswith("http://")):
                insecure_forms.append(f"{url} → {action}")
            if has_pw and form["method"] == "get":
                insecure_forms.append(f"{url} (mot de passe envoyé en GET)")
            for i in form["inputs"]:
                if i["type"] == "password" and i["autocomplete"].lower() not in ("off", "new-password", "current-password"):
                    autocomplete.append(url)
    if mixed:
        out.append(Finding("CFG-MIXED", "Contenu mixte (ressources HTTP sur page HTTPS)", "medium", CAT,
                           "Des scripts ou feuilles de style sont chargés en HTTP depuis une page HTTPS ; ils peuvent être modifiés en transit.",
                           "Charger toutes les ressources en HTTPS (ou ajouter CSP upgrade-insecure-requests).",
                           evidence="\n".join(sorted(mixed)[:20])))
    if insecure_forms:
        out.append(Finding("CFG-INSECURE-FORM", "Formulaire de mot de passe non sécurisé", "high", CAT,
                           "Un mot de passe est envoyé en clair (HTTP) ou dans l'URL (méthode GET, donc journalisé).",
                           "Servir la page et la cible du formulaire en HTTPS et utiliser la méthode POST.",
                           evidence="\n".join(insecure_forms[:10])))
    third_party = set()
    for resp in ctx.pages.values():
        parsed = getattr(resp, "webscan_parsed", None)
        if parsed:
            for src in parsed.scripts:
                host = urlparse(urljoin(resp.url, src)).hostname
                if host and host != ctx.host and src.endswith(".js"):
                    third_party.add(host)
    if third_party:
        out.append(Finding("CFG-THIRDPARTY", "Scripts tiers chargés", "info", CAT,
                           "Des scripts JavaScript sont chargés depuis des domaines tiers : leur compromission compromettrait votre site.",
                           "Limiter les scripts tiers, les héberger localement ou utiliser Subresource Integrity (attribut integrity).",
                           evidence="\n".join(sorted(third_party))))
    return out
