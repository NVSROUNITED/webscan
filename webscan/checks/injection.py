"""Indicateurs non destructifs de XSS réfléchi, d'injection SQL (erreurs) et de redirection ouverte.

Uniquement des requêtes GET, avec des valeurs inoffensives. Aucune charge qui modifie des données,
aucune injection temporelle ou booléenne, aucun formulaire POST soumis.
"""
from __future__ import annotations

import re
import secrets
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

from ..models import Finding

CAT = "Injections (indicateurs)"

# Analyse statique DOM XSS : une source contrôlée par l'utilisateur qui atteint un sink dangereux.
DOM_SOURCES = re.compile(
    r"location\.(?:hash|search|href|pathname)|document\.(?:URL|documentURI|baseURI|referrer|cookie)"
    r"|window\.name|location(?!\.)|\.referrer")
DOM_SINKS = re.compile(
    r"\.innerHTML\s*=|\.outerHTML\s*=|document\.write(?:ln)?\s*\(|\.insertAdjacentHTML\s*\("
    r"|\beval\s*\(|new\s+Function\s*\(|\.setAttribute\s*\(\s*['\"]on|jQuery\s*\(|\$\s*\(|\.html\s*\("
    r"|\.outerHTML|\.setInnerHTML|\.srcdoc\s*=")

SQL_ERRORS = [
    r"you have an error in your sql syntax", r"warning: mysql", r"mysqli?_fetch", r"unclosed quotation mark after the character string",
    r"quoted string not properly terminated", r"pg_query\(\)", r"postgresql.*error", r"syntax error at or near",
    r"ora-\d{5}", r"sqlite3?\.operationalerror", r"sqlstate\[", r"microsoft ole db provider for sql server",
    r"odbc sql server driver", r"unterminated quoted string", r"sql syntax.*mariadb",
]
REDIRECT_PARAMS = ("url", "next", "redirect", "redirect_uri", "redirect_url", "return", "returnurl", "return_to",
                   "returnto", "goto", "dest", "destination", "continue", "target", "rurl", "redir", "callback")
REDIRECT_TARGET = "https://webscan-redirect-test.example/"


def _with_param(url: str, name: str, value: str) -> str:
    p = urlparse(url)
    q = [(k, (value if k == name else v)) for k, v in parse_qsl(p.query, keep_blank_values=True)]
    if name not in dict(q):
        q.append((name, value))
    return urlunparse(p._replace(query=urlencode(q)))


def _targets(ctx, limit: int) -> list[tuple[str, str]]:
    """Liste de (url, paramètre) à tester : paramètres d'URL des pages explorées + formulaires GET."""
    out: list[tuple[str, str]] = []
    seen = set()
    for url in list(dict.fromkeys(ctx.visited + list(ctx.pages))):
        p = urlparse(url)
        for k, _ in parse_qsl(p.query, keep_blank_values=True):
            key = (p.path, k)
            if key not in seen:
                seen.add(key)
                out.append((url, k))
    for form in ctx.forms:
        if form["method"] != "get" or not ctx.client.in_scope(form["action_url"]):
            continue
        base = form["action_url"]
        defaults = {i["name"]: (i["value"] or "test") for i in form["inputs"] if i["type"] not in ("submit", "button", "file")}
        for name in defaults:
            key = (urlparse(base).path, name)
            if key in seen or form_has_password(form):
                continue
            seen.add(key)
            p = urlparse(base)
            q = dict(parse_qsl(p.query)) | defaults
            out.append((urlunparse(p._replace(query=urlencode(q))), name))
    return out[:limit]


def form_has_password(form) -> bool:
    return any(i["type"] == "password" for i in form["inputs"])


def _dom_xss(ctx) -> list[Finding]:
    """Indicateurs de DOM XSS par analyse statique : une source (location, referrer, cookie…) qui
    alimente un sink dangereux (innerHTML, document.write, eval…) dans le JavaScript du même hôte."""
    out: list[Finding] = []
    hits: list[str] = []
    scanned: set[str] = set()

    def inspect(where: str, code: str) -> None:
        if DOM_SOURCES.search(code) and DOM_SINKS.search(code):
            # On rapproche source et sink : on garde quelques lignes contenant un sink proche d'une source.
            for m in DOM_SINKS.finditer(code):
                window = code[max(0, m.start() - 200): m.end() + 60]
                if DOM_SOURCES.search(window):
                    line = window.strip().splitlines()[-1] if window.strip().splitlines() else window.strip()
                    hits.append(f"{where} : …{line.strip()[:160]}")
                    if len(hits) >= 20:
                        return

    for resp in ([ctx.home] if ctx.home is not None else []) + list(ctx.pages.values()):
        ct = resp.headers.get("Content-Type", "")
        if "html" in ct:
            # Scripts inline.
            for m in re.finditer(r"<script\b[^>]*>(.*?)</script>", resp.text, re.S | re.I):
                inspect(resp.url + " (script inline)", m.group(1))
        parsed = getattr(resp, "webscan_parsed", None)
        if not parsed:
            continue
        for src in parsed.scripts:
            full = urljoin(resp.url, src)
            if not full.endswith(".js") or full in scanned or not ctx.client.in_scope(full):
                continue
            scanned.add(full)
            if len(scanned) > 25:
                break
            try:
                js = ctx.client.get(full)
            except Exception:
                continue
            inspect(full, js.text)

    if hits:
        out.append(Finding("INJ-DOMXSS", "Indice de XSS DOM (source utilisateur vers sink dangereux)", "medium", CAT,
                           "Du JavaScript du site écrit une donnée issue de l'URL, du referer ou des cookies directement "
                           "dans la page (innerHTML, document.write, eval…). Si cette donnée n'est pas assainie, un "
                           "attaquant peut exécuter du script via un lien piégé, sans que le serveur voie la charge (XSS DOM).",
                           "Ne jamais injecter de donnée non fiable dans le HTML : utiliser textContent, "
                           "element.setAttribute avec des valeurs validées, ou une bibliothèque d'assainissement "
                           "(DOMPurify). Éviter eval/new Function/document.write.",
                           evidence="\n".join(hits[:15]),
                           references=["https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html"]))
    return out


def run(ctx) -> list[Finding]:
    out: list[Finding] = []
    limit = int(ctx.options.get("max_params", 40))
    targets = _targets(ctx, limit)
    reported = set()
    for url, param in targets:
        path = urlparse(url).path
        # 1) XSS réfléchi : marqueur unique contenant des caractères HTML spéciaux
        token = "wsx" + secrets.token_hex(4)
        probe = f'{token}"\'<i>{token}'
        try:
            r = ctx.client.get(_with_param(url, param, probe))
            body = r.text
            if f"<i>{token}" in body and "html" in r.headers.get("Content-Type", "") and ("XSS", path, param) not in reported:
                reported.add(("XSS", path, param))
                out.append(Finding("INJ-XSS", f"XSS réfléchi probable (paramètre « {param} »)", "high", CAT,
                                   "Une valeur contenant du HTML est renvoyée dans la page sans encodage. Un attaquant pourrait faire exécuter du JavaScript dans le navigateur d'une victime via un lien piégé.",
                                   "Encoder systématiquement les sorties selon le contexte (HTML, attribut, JS), utiliser un moteur de templates qui échappe par défaut, et ajouter une CSP stricte.",
                                   evidence=f"Valeur envoyée : {probe}\nRetrouvée non encodée dans la réponse.", url=r.url,
                                   references=["https://owasp.org/www-community/attacks/xss/",
                                               "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html"]))
        except Exception:
            pass

        # 2) Injection SQL : une apostrophe, puis recherche de messages d'erreur de base de données
        try:
            orig = dict(parse_qsl(urlparse(url).query)).get(param, "1")
            r = ctx.client.get(_with_param(url, param, orig + "'\""))
            low = r.text.lower()
            hit = next((p for p in SQL_ERRORS if re.search(p, low)), None)
            if hit and ("SQL", path, param) not in reported:
                base = ctx.client.get(url).text.lower()
                if not re.search(hit, base):
                    reported.add(("SQL", path, param))
                    m = re.search(hit, low)
                    snippet = r.text[max(0, m.start() - 80): m.end() + 120] if m else ""
                    out.append(Finding("INJ-SQLI", f"Injection SQL probable (paramètre « {param} »)", "critical", CAT,
                                       "Une apostrophe dans le paramètre provoque une erreur de base de données : la valeur est vraisemblablement insérée telle quelle dans une requête SQL.",
                                       "Utiliser exclusivement des requêtes préparées / paramétrées (ou un ORM), valider les entrées et masquer les erreurs détaillées en production.",
                                       evidence=snippet.strip(), url=r.url,
                                       references=["https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html"]))
        except Exception:
            pass

        # 3) Redirection ouverte
        if param.lower() in REDIRECT_PARAMS and ("REDIR", path, param) not in reported:
            for payload in (REDIRECT_TARGET, "//webscan-redirect-test.example/"):
                try:
                    r = ctx.client.get(_with_param(url, param, payload), allow_redirects=False)
                except Exception:
                    continue
                loc = r.headers.get("Location", "")
                refresh = re.search(r"http-equiv=[\"']?refresh[^>]+url=([^\"'>]+)", r.text[:5000], re.I)
                dest = loc or (refresh.group(1) if refresh else "")
                if "webscan-redirect-test.example" in urlparse(dest if "//" in dest else "http:" + dest).netloc:
                    reported.add(("REDIR", path, param))
                    out.append(Finding("INJ-REDIRECT", f"Redirection ouverte (paramètre « {param} »)", "medium", CAT,
                                       "Le site redirige vers n'importe quel domaine fourni dans le paramètre. Utile aux campagnes d'hameçonnage qui empruntent la réputation de votre domaine.",
                                       "N'autoriser que des chemins relatifs ou une liste blanche de domaines de destination.",
                                       evidence=f"{param}={payload}\nHTTP {r.status_code} → {dest}", url=r.url,
                                       references=["https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html"]))
                    break

    out.extend(_dom_xss(ctx))

    out.append(Finding("INJ-SUMMARY", "Couverture des tests d'injection", "info", CAT,
                       f"{len(targets)} paramètre(s) testé(s) en GET (XSS réfléchi, erreurs SQL, redirection ouverte) "
                       "+ analyse statique DOM XSS du JavaScript. Les formulaires POST et les tests en aveugle ne sont pas "
                       "couverts par défaut : utilisez le profil pentest/--aggressive, ZAP ou nuclei pour aller plus loin.",
                       evidence="\n".join(f"{urlparse(u).path} ?{p}" for u, p in targets[:30])))
    return out
