"""Détection non destructive de SSRF (Server-Side Request Forgery).

Pour chaque paramètre susceptible de contenir une URL, WebScan remplace la valeur par des adresses
internes inoffensives à lire (boucle locale, service de métadonnées cloud, fichiers système publics)
et cherche dans la réponse une signature qui ne peut venir que d'une requête faite par le serveur.
Option : une URL de rappel hors bande (interactsh, Burp Collaborator, webhook.site…) pour détecter les SSRF « aveugles ».
Uniquement des requêtes GET, aucune écriture, aucun balayage de ports interne.
"""
from __future__ import annotations

import re
import secrets
from urllib.parse import parse_qsl, urlparse

from ..models import Finding
from .injection import _targets, _with_param

CAT = "SSRF"

NAME_HINTS = re.compile(r"(url|uri|link|src|source|href|dest|image|img|picture|avatar|icon|feed|rss|host|domain|site|proxy|"
                        r"fetch|load|file|document|doc|page|callback|webhook|endpoint|api|target|preview|download|import|remote|resource)", re.I)

# (charge, signature regex attendue, sévérité, explication)
PROBES = [
    ("http://169.254.169.254/latest/meta-data/", r"\b(ami-id|instance-id|iam/|security-credentials|hostname)\b", "critical",
     "le service de métadonnées AWS/OpenStack (169.254.169.254) a répondu : des identifiants cloud temporaires pourraient être volés"),
    ("http://169.254.169.254/metadata/instance?api-version=2021-02-01", r"\"(compute|azEnvironment|vmId)\"", "critical",
     "le service de métadonnées Azure a répondu"),
    ("http://metadata.google.internal/computeMetadata/v1/", r"Metadata-Flavor|computeMetadata", "critical",
     "le service de métadonnées Google Cloud a répondu"),
    ("file:///etc/passwd", r"root:[x*]:0:0:", "critical",
     "le serveur lit des fichiers locaux via le schéma file:// (/etc/passwd renvoyé)"),
    ("file:///c:/windows/win.ini", r"\[(fonts|extensions)\]|for 16-bit app support", "critical",
     "le serveur lit des fichiers locaux via le schéma file:// (win.ini renvoyé)"),
    ("http://127.0.0.1:22/", r"SSH-\d\.\d", "high",
     "une requête vers la boucle locale du serveur (127.0.0.1:22) a renvoyé la bannière SSH interne"),
    ("http://[::1]:22/", r"SSH-\d\.\d", "high",
     "une requête vers la boucle locale IPv6 (::1:22) a renvoyé la bannière SSH interne"),
]


def candidates(ctx, limit: int) -> list[tuple[str, str]]:
    out = []
    for url, param in _targets(ctx, 200):
        value = dict(parse_qsl(urlparse(url).query)).get(param, "")
        if NAME_HINTS.search(param) or re.match(r"(https?:)?//|[\w.-]+\.\w{2,}/", value):
            out.append((url, param))
    return out[:limit]


def run(ctx) -> list[Finding]:
    out: list[Finding] = []
    targets = candidates(ctx, int(ctx.options.get("max_ssrf_params", 15)))
    callback = (ctx.options.get("ssrf_callback") or "").strip().rstrip("/")
    tokens = []
    for url, param in targets:
        try:
            baseline = ctx.client.get(url).text
        except Exception:
            continue
        hit = False
        for payload, sig, sev, why in PROBES:
            if re.search(sig, baseline):
                continue  # la signature est déjà présente sans la charge : pas concluant
            try:
                r = ctx.client.get(_with_param(url, param, payload), allow_redirects=False)
            except Exception:
                continue
            m = re.search(sig, r.text)
            # Évite le faux positif quand le serveur se contente de renvoyer la charge : la signature
            # trouvée ne doit pas être un simple reflet de l'URL envoyée (ex. « computeMetadata » est dans la charge).
            if m and m.group(0).lower() in payload.lower():
                m = None
            if m:
                snippet = m.group(0) + " ****(suite masquée)"  # on ne recopie pas le contenu interne dans le rapport
                out.append(Finding("SSRF-CONFIRMED", f"SSRF confirmée (paramètre « {param} »)", sev, CAT,
                                   f"Le serveur effectue lui-même la requête vers l'URL fournie dans « {param} » : {why}. "
                                   "Un attaquant peut ainsi atteindre le réseau interne, des services d'administration ou des secrets.",
                                   "Ne jamais récupérer une URL fournie par l'utilisateur sans contrôle : liste blanche de domaines, "
                                   "résolution DNS puis refus des adresses privées/réservées (127.0.0.0/8, 10/8, 172.16/12, 192.168/16, 169.254/16, ::1, fc00::/7), "
                                   "schémas limités à https, pas de redirections suivies, et sur le cloud IMDSv2 obligatoire.",
                                   evidence=f"{param}={payload}\nSignature trouvée dans la réponse : {snippet}", url=r.url,
                                   references=["https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/",
                                               "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html"]))
                hit = True
                break
        if hit:
            continue
        if callback:
            token = f"ws{secrets.token_hex(5)}"
            tokens.append(f"{token}  →  {urlparse(url).path} ?{param}")
            try:
                ctx.client.get(_with_param(url, param, f"{callback}/{token}"), allow_redirects=False)
            except Exception:
                pass
    if tokens:
        out.append(Finding("SSRF-OOB", "Tests SSRF hors bande envoyés : à vérifier", "info", CAT,
                           f"Des URL de rappel ont été envoyées vers {callback}. Si votre serveur de rappel reçoit une requête "
                           "contenant l'un des jetons ci-dessous, le paramètre correspondant est vulnérable à une SSRF aveugle.",
                           "Consultez les journaux de votre serveur de rappel (interactsh, Burp Collaborator, webhook.site).",
                           evidence="\n".join(tokens)))
    out.append(Finding("SSRF-SUMMARY", "Couverture des tests SSRF", "info", CAT,
                       f"{len(targets)} paramètre(s) pouvant contenir une URL testé(s) (métadonnées cloud, file://, boucle locale)."
                       + ("" if callback else " Pour détecter les SSRF aveugles, fournissez une URL de rappel (--ssrf-callback) ou activez nuclei, qui utilise interactsh."),
                       evidence="\n".join(f"{urlparse(u).path} ?{p}" for u, p in targets) or "aucun paramètre candidat trouvé"))
    return out
