"""Exposition d'API : documentation Swagger/OpenAPI, introspection GraphQL, endpoints Actuator.

Uniquement des requêtes GET non destructives vers des chemins bien connus, dans le périmètre de la cible.
"""
from __future__ import annotations

import json
import re

from ..models import Finding

CAT = "API"

SWAGGER_PATHS = ["/swagger.json", "/swagger/v1/swagger.json", "/openapi.json", "/v3/api-docs", "/v2/api-docs",
                 "/api-docs", "/api/swagger.json", "/swagger-ui.html", "/swagger-ui/index.html", "/api/docs"]
GRAPHQL_PATHS = ["/graphql", "/api/graphql", "/v1/graphql", "/graphql/v1", "/query", "/graphiql"]
ACTUATOR_PATHS = ["/actuator", "/actuator/env", "/actuator/health", "/actuator/mappings", "/actuator/heapdump",
                  "/env", "/metrics", "/trace", "/httptrace", "/configprops"]
INTROSPECTION = "{__schema{queryType{name} types{name kind}}}"
SENSITIVE_ACTUATOR = ("/actuator/env", "/actuator/heapdump", "/actuator/mappings", "/env", "/configprops",
                      "/trace", "/httptrace")


def _base(ctx) -> str:
    return f"{ctx.parsed.scheme}://{ctx.parsed.netloc}"


def run(ctx) -> list[Finding]:
    out: list[Finding] = []
    base = _base(ctx)

    # 1) Documentation d'API exposée (Swagger / OpenAPI).
    for path in SWAGGER_PATHS:
        try:
            r = ctx.client.get(base + path, allow_redirects=False)
        except Exception:
            continue
        if r.status_code != 200:
            continue
        body = r.text[:4000]
        looks = ('"swagger"' in body or '"openapi"' in body or "swagger-ui" in body.lower()
                 or "SwaggerUIBundle" in body)
        if looks:
            out.append(Finding(f"API-SWAGGER", "Documentation d'API exposée (Swagger / OpenAPI)", "low", CAT,
                               f"La documentation interactive de l'API est accessible publiquement sur {path}. Elle décrit "
                               "tous les endpoints, paramètres et modèles de données : une carte complète de la surface "
                               "d'attaque pour un attaquant.",
                               "Restreindre l'accès à la documentation (authentification, filtrage par IP) ou ne pas la "
                               "déployer en production.",
                               evidence=f"GET {path} → HTTP 200\n{body[:200]}", url=r.url,
                               references=["https://owasp.org/www-project-api-security/"]))
            break

    # 2) Introspection GraphQL activée.
    for path in GRAPHQL_PATHS:
        url = base + path
        try:
            r = ctx.client.get(url + ("&" if "?" in url else "?") + "query=" + INTROSPECTION, allow_redirects=False)
        except Exception:
            continue
        body = r.text[:6000]
        if r.status_code == 200 and ('"__schema"' in body or '"queryType"' in body
                                     or ('"data"' in body and '"types"' in body)):
            out.append(Finding("API-GRAPHQL-INTROSPECT", "Introspection GraphQL activée", "medium", CAT,
                               f"L'endpoint GraphQL {path} répond aux requêtes d'introspection : un attaquant obtient le "
                               "schéma complet (types, champs, mutations), ce qui révèle des opérations cachées et facilite "
                               "l'exploitation (accès à des données ou des mutations non prévues pour le public).",
                               "Désactiver l'introspection en production (ex. introspection: false avec Apollo), limiter la "
                               "profondeur/complexité des requêtes et appliquer un contrôle d'accès par champ.",
                               evidence=f"GET {path}?query={{__schema...}} → HTTP {r.status_code}\n{body[:200]}", url=r.url,
                               references=["https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html"]))
            break
        if r.status_code in (400, 405) and "graphql" in body.lower():
            # Endpoint présent mais l'introspection par GET est refusée : simple info.
            out.append(Finding("API-GRAPHQL", "Endpoint GraphQL détecté", "info", CAT,
                               f"Un endpoint GraphQL est présent sur {path}. L'introspection par GET n'a pas abouti ; "
                               "vérifiez manuellement (POST) si l'introspection est activée.",
                               "Si l'introspection est activée, la désactiver en production.", url=r.url))
            break

    # 3) Spring Boot Actuator (ou endpoints de gestion) exposés.
    exposed = []
    for path in ACTUATOR_PATHS:
        try:
            r = ctx.client.get(base + path, allow_redirects=False)
        except Exception:
            continue
        if r.status_code != 200:
            continue
        ct = r.headers.get("Content-Type", "")
        if "json" not in ct and not r.text.strip().startswith(("{", "[")):
            continue
        try:
            data = json.loads(r.text[:200000])
        except Exception:
            data = None
        if data is not None or path in ("/actuator", "/env", "/metrics"):
            exposed.append(path)
    if exposed:
        sensitive = [p for p in exposed if p in SENSITIVE_ACTUATOR]
        sev = "high" if sensitive else "medium"
        out.append(Finding("API-ACTUATOR", "Endpoints de gestion (Spring Boot Actuator) exposés", sev, CAT,
                           f"Des endpoints d'administration sont accessibles sans authentification : {', '.join(exposed)}. "
                           + ("Certains exposent la configuration, les variables d'environnement ou un dump mémoire "
                              "(mots de passe, clés, jetons) : compromission directe." if sensitive else
                              "Ils révèlent l'état interne et la configuration de l'application."),
                           "Protéger les endpoints Actuator par authentification, n'exposer que /actuator/health et "
                           "/actuator/info, et ne jamais exposer env/heapdump/mappings publiquement "
                           "(management.endpoints.web.exposure.include).",
                           evidence="\n".join(f"GET {p} → HTTP 200" for p in exposed),
                           references=["https://docs.spring.io/spring-boot/docs/current/reference/html/actuator.html"]))
    return out
