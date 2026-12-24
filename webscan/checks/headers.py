from __future__ import annotations

import re

from ..models import Finding

CAT = "En-têtes de sécurité"
OWASP_HEADERS = "https://owasp.org/www-project-secure-headers/"


def run(ctx) -> list[Finding]:
    r = ctx.home
    if r is None:
        return []
    h = {k.lower(): v for k, v in r.headers.items()}
    url = r.url
    out: list[Finding] = []

    if ctx.is_https or url.startswith("https://"):
        hsts = h.get("strict-transport-security")
        if not hsts:
            out.append(Finding("HDR-HSTS-MISSING", "En-tête Strict-Transport-Security absent", "medium", CAT,
                               "Sans HSTS, un attaquant en position d'interception peut forcer une connexion HTTP non chiffrée (SSL stripping).",
                               "Ajouter : Strict-Transport-Security: max-age=31536000; includeSubDomains",
                               url=url, references=["https://developer.mozilla.org/docs/Web/HTTP/Headers/Strict-Transport-Security"]))
        else:
            m = re.search(r"max-age=(\d+)", hsts)
            if not m or int(m.group(1)) < 15552000:
                out.append(Finding("HDR-HSTS-SHORT", "Durée HSTS trop courte", "low", CAT,
                                   "Le max-age HSTS est inférieur à 6 mois, ce qui réduit la protection.",
                                   "Utiliser max-age=31536000 (1 an) au minimum.", evidence=hsts, url=url))

    csp = h.get("content-security-policy")
    if not csp:
        sev = "medium" if "text/html" in h.get("content-type", "") else "low"
        out.append(Finding("HDR-CSP-MISSING", "Politique Content-Security-Policy absente", sev, CAT,
                           "Aucune CSP n'est définie : en cas de faille XSS, rien ne limite l'exécution de scripts injectés.",
                           "Définir une CSP stricte, par exemple : default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'",
                           url=url, references=["https://developer.mozilla.org/docs/Web/HTTP/CSP"]))
    else:
        weak = [t for t in ("'unsafe-inline'", "'unsafe-eval'", " * ", "data:") if t in f" {csp} "]
        if weak:
            out.append(Finding("HDR-CSP-WEAK", "Politique CSP permissive", "low", CAT,
                               f"La CSP contient des directives qui affaiblissent la protection : {', '.join(w.strip() for w in weak)}.",
                               "Supprimer 'unsafe-inline' et 'unsafe-eval' (utiliser des nonces ou hashes) et éviter les jokers.",
                               evidence=csp, url=url))

    if "x-frame-options" not in h and "frame-ancestors" not in (csp or ""):
        out.append(Finding("HDR-CLICKJACK", "Protection contre le clickjacking absente", "medium", CAT,
                           "Ni X-Frame-Options ni CSP frame-ancestors : le site peut être intégré dans une iframe malveillante.",
                           "Ajouter X-Frame-Options: DENY (ou SAMEORIGIN) ou CSP frame-ancestors 'self'.", url=url))

    if h.get("x-content-type-options", "").lower() != "nosniff":
        out.append(Finding("HDR-NOSNIFF", "X-Content-Type-Options: nosniff absent", "low", CAT,
                           "Le navigateur peut deviner le type MIME d'une réponse, ce qui facilite certaines attaques.",
                           "Ajouter X-Content-Type-Options: nosniff", url=url))

    if "referrer-policy" not in h:
        out.append(Finding("HDR-REFERRER", "Referrer-Policy absente", "low", CAT,
                           "Des URL complètes (pouvant contenir des jetons) peuvent fuiter vers des sites tiers via l'en-tête Referer.",
                           "Ajouter Referrer-Policy: strict-origin-when-cross-origin", url=url))

    if "permissions-policy" not in h:
        out.append(Finding("HDR-PERMISSIONS", "Permissions-Policy absente", "info", CAT,
                           "Les fonctionnalités sensibles du navigateur (caméra, micro, géolocalisation) ne sont pas restreintes.",
                           "Ajouter par exemple Permissions-Policy: camera=(), microphone=(), geolocation=()", url=url))

    for name in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"):
        val = h.get(name)
        if val and re.search(r"\d", val):
            out.append(Finding(f"HDR-DISCLOSURE-{name.upper()}", f"Divulgation de version via l'en-tête {name}", "low", CAT,
                               "La version exacte du logiciel est annoncée, ce qui aide un attaquant à cibler des vulnérabilités connues.",
                               f"Masquer ou réduire l'en-tête {name} (ex. server_tokens off sous nginx, ServerTokens Prod sous Apache, expose_php=Off).",
                               evidence=f"{name}: {val}", url=url))
    return out
