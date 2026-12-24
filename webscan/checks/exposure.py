"""Recherche de fichiers et répertoires sensibles exposés (requêtes GET uniquement)."""
from __future__ import annotations

import re
import uuid

from ..http import read_tolerant
from ..models import Finding

CAT = "Fichiers exposés"

# (chemin, sévérité, titre, signature regex attendue dans le corps ou None, remédiation)
PATHS = [
    ("/.git/HEAD", "high", "Dépôt Git exposé", r"^ref: refs/", "Bloquer l'accès à /.git dans la configuration du serveur et ne pas déployer ce dossier."),
    ("/.git/config", "high", "Configuration Git exposée", r"\[core\]", "Bloquer l'accès à /.git."),
    ("/.svn/entries", "high", "Dépôt SVN exposé", r"^\d+\s*$|dir", "Bloquer l'accès à /.svn."),
    ("/.hg/hgrc", "high", "Dépôt Mercurial exposé", r"\[paths\]", "Bloquer l'accès à /.hg."),
    ("/.env", "critical", "Fichier .env exposé (secrets probables)", r"^[A-Z0-9_]+\s*=", "Supprimer le fichier de la racine web, bloquer les fichiers .* et changer tous les secrets qu'il contenait."),
    ("/.env.local", "critical", "Fichier .env.local exposé", r"^[A-Z0-9_]+\s*=", "Supprimer le fichier et changer les secrets."),
    ("/.env.production", "critical", "Fichier .env.production exposé", r"^[A-Z0-9_]+\s*=", "Supprimer le fichier et changer les secrets."),
    ("/config.php.bak", "high", "Sauvegarde de configuration PHP exposée", r"<\?php", "Supprimer les fichiers de sauvegarde de la racine web."),
    ("/wp-config.php.bak", "critical", "Sauvegarde wp-config exposée", r"DB_PASSWORD", "Supprimer le fichier et changer le mot de passe de la base."),
    ("/wp-config.php~", "critical", "Sauvegarde wp-config exposée", r"DB_PASSWORD", "Supprimer le fichier et changer le mot de passe de la base."),
    ("/.htpasswd", "high", "Fichier .htpasswd exposé", r"^\w+:\$?", "Bloquer l'accès aux fichiers .ht*."),
    ("/.htaccess", "low", "Fichier .htaccess lisible", r"(RewriteEngine|Deny|Allow|Require)", "Bloquer l'accès aux fichiers .ht*."),
    ("/.DS_Store", "low", "Fichier .DS_Store exposé", r"Bud1", "Supprimer les .DS_Store et les bloquer côté serveur."),
    ("/phpinfo.php", "medium", "Page phpinfo() exposée", r"phpinfo\(\)|PHP Version", "Supprimer phpinfo.php du serveur."),
    ("/info.php", "medium", "Page phpinfo() exposée", r"phpinfo\(\)|PHP Version", "Supprimer info.php du serveur."),
    ("/server-status", "medium", "Page Apache server-status exposée", r"Apache Server Status", "Restreindre /server-status aux adresses internes."),
    ("/server-info", "medium", "Page Apache server-info exposée", r"Apache Server Information", "Restreindre /server-info aux adresses internes."),
    ("/backup.zip", "high", "Archive de sauvegarde exposée", None, "Retirer les sauvegardes de la racine web."),
    ("/backup.sql", "critical", "Dump SQL exposé", r"(CREATE TABLE|INSERT INTO)", "Retirer les dumps de la racine web et considérer les données comme compromises."),
    ("/dump.sql", "critical", "Dump SQL exposé", r"(CREATE TABLE|INSERT INTO)", "Retirer les dumps de la racine web."),
    ("/database.sql", "critical", "Dump SQL exposé", r"(CREATE TABLE|INSERT INTO)", "Retirer les dumps de la racine web."),
    ("/composer.json", "info", "composer.json accessible", r"\"require\"", "Ne pas exposer les fichiers de dépendances (révèle les versions)."),
    ("/package.json", "info", "package.json accessible", r"\"dependencies\"", "Ne pas exposer les fichiers de dépendances."),
    ("/docker-compose.yml", "medium", "docker-compose.yml exposé", r"services:", "Retirer le fichier de la racine web."),
    ("/actuator/env", "high", "Endpoint Spring Boot Actuator /env exposé", r"propertySources|activeProfiles", "Désactiver ou protéger les endpoints Actuator."),
    ("/actuator/heapdump", "critical", "Heapdump Spring Boot exposé", None, "Désactiver l'endpoint heapdump."),
    ("/actuator", "low", "Spring Boot Actuator exposé", r"_links", "Restreindre les endpoints Actuator."),
    ("/swagger.json", "info", "Documentation d'API Swagger exposée", r"\"(swagger|openapi)\"", "Vérifier que la documentation d'API publique est voulue."),
    ("/v2/api-docs", "info", "Documentation d'API exposée", r"\"swagger\"", "Vérifier que c'est voulu."),
    ("/openapi.json", "info", "Documentation OpenAPI exposée", r"\"openapi\"", "Vérifier que c'est voulu."),
    ("/graphql", "info", "Endpoint GraphQL présent", r"(errors|data)", "Désactiver l'introspection en production."),
    ("/elmah.axd", "high", "Journal d'erreurs ELMAH exposé", r"Error Log", "Restreindre l'accès à elmah.axd."),
    ("/trace.axd", "medium", "trace.axd ASP.NET exposé", r"Application Trace", "Désactiver le traçage ASP.NET."),
    ("/web.config", "high", "web.config lisible", r"<configuration", "Bloquer l'accès aux fichiers de configuration."),
    ("/crossdomain.xml", "info", "crossdomain.xml présent", r"allow-access-from domain=\"\*\"", "Restreindre les domaines autorisés."),
    ("/id_rsa", "critical", "Clé privée SSH exposée", r"PRIVATE KEY", "Retirer la clé et la révoquer."),
    ("/.aws/credentials", "critical", "Identifiants AWS exposés", r"aws_access_key_id", "Retirer le fichier et révoquer les clés."),
    ("/debug/pprof/", "medium", "Profilage Go pprof exposé", r"Types of profiles", "Ne pas exposer pprof en production."),
    ("/adminer.php", "high", "Adminer (gestion de BDD) exposé", r"adminer", "Retirer ou protéger Adminer."),
    ("/phpmyadmin/", "medium", "phpMyAdmin exposé", r"phpMyAdmin", "Restreindre l'accès à phpMyAdmin (VPN, liste d'IP)."),
]

ADMIN_PATHS = ["/admin/", "/administrator/", "/wp-admin/", "/wp-login.php", "/login", "/user/login", "/manager/html"]


CHALLENGE = re.compile(r"(cf-chl|challenge-platform|Just a moment\.\.\.|Checking your browser|DDoS protection by|"
                       r"captcha|slowAES|aes\.js|document\.cookie\s*=\s*\"__test|This site requires Javascript to work|"
                       r"_Incapsula_|sgcaptcha|Attention Required!)", re.I)


def is_challenge(text: str) -> bool:
    """Page anti-bot (Cloudflare, hébergeurs gratuits, Incapsula…) renvoyée en HTTP 200 à la place du vrai contenu."""
    return bool(CHALLENGE.search(text[:20000])) or (len(text) < 3000 and bool(re.search(r"location\.reload\(|http-equiv=[\"']?refresh", text, re.I)))


def _soft404_signature(ctx):
    try:
        r = ctx.client.get(f"{ctx.client.base_url}/{uuid.uuid4().hex}.html", allow_redirects=False)
        return r.status_code, len(r.content)
    except Exception:
        return None, None


def run(ctx) -> list[Finding]:
    out: list[Finding] = []
    base = f"{ctx.parsed.scheme}://{ctx.parsed.netloc}"
    s404_code, s404_len = _soft404_signature(ctx)
    challenged: list[str] = []

    for path, sev, title, sig, fix in PATHS:
        url = base + path
        try:
            r = ctx.client.get(url, allow_redirects=False, stream=True)
            body = read_tolerant(r, 65536) if r.status_code == 200 else b""
            r.close()
        except Exception:
            continue
        if r.status_code != 200:
            continue
        text = body.decode("utf-8", "replace")
        if is_challenge(text):
            challenged.append(path)
            continue
        if sig is None:
            ctype = r.headers.get("Content-Type", "")
            if "html" in ctype or (s404_code == 200 and abs(len(body) - (s404_len or 0)) < 50):
                continue
        elif not re.search(sig, text, re.I | re.M):
            continue
        if sev == "critical":  # ne jamais recopier de secrets dans le rapport
            text = re.sub(r"(?m)^([^=:\n]{1,60}[=:])\s*\S.*$", r"\1 ****(masqué)", text)
            text = re.sub(r"(-----BEGIN [A-Z ]*PRIVATE KEY-----).*", r"\1 ****(masqué)", text, flags=re.S)
        out.append(Finding(f"EXPO{path.upper().replace('/', '-').replace('.', '')}", title, sev, CAT,
                           f"La ressource {path} est accessible publiquement et son contenu correspond à la signature attendue.",
                           fix, evidence=text[:300], url=url))

    found_admin = []
    for path in ADMIN_PATHS:
        try:
            r = ctx.client.get(base + path, allow_redirects=False)
        except Exception:
            continue
        if r.status_code == 200 and is_challenge(r.text):
            challenged.append(path)
            continue
        if r.status_code in (200, 401) and not (s404_code == 200 and abs(len(r.content) - (s404_len or 0)) < 50):
            found_admin.append(f"{path} (HTTP {r.status_code})")
    if found_admin:
        out.append(Finding("EXPO-ADMIN", "Interfaces d'administration accessibles", "info", CAT,
                           "Des pages d'administration ou de connexion sont accessibles depuis Internet.",
                           "Restreindre l'accès (liste d'IP, VPN), activer la double authentification et limiter les tentatives de connexion.",
                           evidence="\n".join(found_admin)))

    if challenged:
        out.append(Finding("EXPO-CHALLENGE", "Page de défi anti-bot : chemins non vérifiables", "info", CAT,
                           "Le site a répondu par une page de défi anti-bot (HTTP 200) à certaines requêtes. Ces chemins n'ont pas pu être vérifiés "
                           "et ne sont pas signalés comme exposés.",
                           "Relancez avec un débit plus faible (--rate 1), ou autorisez l'adresse IP du scanner dans le pare-feu applicatif de l'hébergeur.",
                           evidence="\n".join(challenged)))

    # security.txt et robots.txt
    try:
        r = ctx.client.get(base + "/.well-known/security.txt", allow_redirects=False)
        if r.status_code != 200 or "contact:" not in r.text.lower():
            out.append(Finding("EXPO-SECURITYTXT", "Fichier security.txt absent", "info", CAT,
                               "security.txt indique aux chercheurs comment signaler une vulnérabilité (RFC 9116).",
                               "Publier /.well-known/security.txt avec au moins Contact: et Expires:.",
                               references=["https://securitytxt.org/"]))
    except Exception:
        pass
    try:
        r = ctx.client.get(base + "/robots.txt", allow_redirects=False)
        if r.status_code == 200 and "disallow" in r.text.lower():
            paths = [l.split(":", 1)[1].strip() for l in r.text.splitlines() if l.lower().startswith("disallow:")]
            interesting = [p for p in paths if re.search(r"admin|backup|private|secret|config|old|test|dev|internal", p, re.I)]
            if interesting:
                out.append(Finding("EXPO-ROBOTS", "robots.txt révèle des chemins sensibles", "info", CAT,
                                   "robots.txt n'est pas un mécanisme de sécurité : il signale publiquement des emplacements intéressants.",
                                   "Protéger ces chemins par authentification plutôt que de les cacher via robots.txt.",
                                   evidence="\n".join(interesting[:20]), url=base + "/robots.txt"))
    except Exception:
        pass

    # Listing de répertoires sur les pages explorées et quelques dossiers courants
    candidates = {base + p for p in ("/uploads/", "/images/", "/files/", "/backup/", "/assets/", "/static/", "/wp-content/uploads/")}
    for url in candidates:
        try:
            r = ctx.client.get(url, allow_redirects=False)
        except Exception:
            continue
        if r.status_code == 200 and re.search(r"<title>Index of /|Directory listing for|\[To Parent Directory\]", r.text, re.I):
            out.append(Finding("EXPO-DIRLIST", "Listing de répertoire activé", "medium", CAT,
                               f"Le contenu du répertoire {url} est listé publiquement.",
                               "Désactiver l'indexation automatique (Options -Indexes sous Apache, autoindex off sous nginx).",
                               url=url))
    return out
