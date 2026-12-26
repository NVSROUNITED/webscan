"""Découverte de contenu par dictionnaire (équivalent intégré de gobuster/dirb).

Teste une liste de chemins courants (dossiers, fichiers d'administration, sauvegardes, fichiers
de configuration) par des requêtes GET uniquement, en comparant chaque réponse à une signature de
« page inexistante » (soft-404) pour éviter les faux positifs. Aucune écriture, aucune force brute
d'identifiants : seule l'existence des ressources est vérifiée, dans le périmètre de l'hôte autorisé.
"""
from __future__ import annotations

import re
import uuid

from ..http import read_tolerant
from ..models import Finding
from .exposure import is_challenge

CAT = "Découverte de contenu"

# Dictionnaire compact, orienté « ce qui expose le plus » (sans recouper exposure.py).
WORDLIST = [
    "admin/", "administrator/", "login/", "wp-admin/", "wp-login.php", "user/login", "cpanel/",
    "phpmyadmin/", "pma/", "adminer.php", "dbadmin/", "manager/html", "console/", "shell/",
    "api/", "api/v1/", "api/v2/", "graphql", "rest/", "swagger/", "swagger-ui/", "openapi.json",
    "actuator/", "metrics", "health", "status", "server-status", "nginx_status", "debug/",
    "backup/", "backups/", "bak/", "old/", "tmp/", "temp/", "cache/", "logs/", "log/",
    "config/", "conf/", "settings/", "setup/", "install/", "installer/", "upgrade/",
    "uploads/", "upload/", "files/", "download/", "downloads/", "assets/", "static/", "media/",
    "private/", "secret/", "internal/", "hidden/", "data/", "db/", "database/", "sql/", "dump/",
    "test/", "testing/", "dev/", "staging/", "demo/", "sample/", "example/", "beta/",
    "backup.zip", "backup.tar.gz", "www.zip", "site.zip", "web.zip", "database.zip", "dump.tar.gz",
    "config.php", "configuration.php", "settings.php", "web.config", "app.config", "config.yml",
    "config.yaml", "config.json", "settings.json", "credentials.json", "secrets.yml", "secrets.json",
    ".aws/credentials", ".ssh/id_rsa", "id_rsa", "id_rsa.pub", ".bash_history", ".npmrc", ".dockercfg",
    "docker-compose.yml", "Dockerfile", "Makefile", "package-lock.json", "yarn.lock", "composer.lock",
    "readme.md", "README.txt", "changelog.txt", "CHANGELOG.md", "todo.txt", "notes.txt",
    "robots.txt", "sitemap.xml", "crossdomain.xml", "humans.txt", ".well-known/",
    "info.php", "test.php", "phptest.php", "shell.php", "cmd.php", "c99.php", "webshell.php",
    "error_log", "access_log", "debug.log", "app.log", "laravel.log",
]


def run(ctx) -> list[Finding]:
    base = f"{ctx.parsed.scheme}://{ctx.parsed.netloc}"

    # Signature soft-404 : un chemin aléatoire qui ne devrait pas exister.
    def signature():
        try:
            r = ctx.client.get(f"{base}/{uuid.uuid4().hex}-{uuid.uuid4().hex}", allow_redirects=False)
            return r.status_code, len(r.content)
        except Exception:
            return None, None

    s_code, s_len = signature()
    found: list[dict] = []
    challenged = 0

    for path in WORDLIST:
        url = f"{base}/{path}"
        try:
            r = ctx.client.get(url, allow_redirects=False, stream=True)
            body = read_tolerant(r, 4096) if r.status_code == 200 else b""
            r.close()
        except Exception:
            continue
        code = r.status_code
        if code == 200 and is_challenge(body.decode("utf-8", "replace")):
            challenged += 1
            continue
        # On retient 200 (hors soft-404), ainsi que 401/403 (la ressource existe mais est protégée).
        if code == 200:
            if s_code == 200 and s_len is not None and abs(len(r.content) - s_len) < 64:
                continue  # le serveur répond 200 à tout : soft-404
            found.append({"Chemin": "/" + path, "Code": str(code), "État": "accessible"})
        elif code in (401, 403):
            found.append({"Chemin": "/" + path, "Code": str(code), "État": "protégé (existe)"})
        elif code in (301, 302, 307, 308):
            loc = r.headers.get("Location", "")
            if loc and not loc.rstrip("/").endswith(ctx.parsed.netloc):
                found.append({"Chemin": "/" + path, "Code": str(code), "État": f"redirige vers {loc[:80]}"})

    out: list[Finding] = []
    if found:
        # Chemins jugés sensibles -> remontés en « low » pour attirer l'attention ; le reste en « info ».
        sensitive = re.compile(r"(admin|login|backup|bak|old|dump|sql|config|secret|private|credential|"
                               r"\.aws|\.ssh|id_rsa|\.env|console|shell|phpmyadmin|adminer|actuator|debug)", re.I)
        hot = [f for f in found if sensitive.search(f["Chemin"]) and f["État"] != "protégé (existe)"]
        sev = "low" if hot else "info"
        out.append(Finding("DISC-PATHS", f"{len(found)} chemin(s) découvert(s) par dictionnaire", sev, CAT,
                           f"La découverte de contenu (dictionnaire de {len(WORDLIST)} entrées) a trouvé "
                           f"{len(found)} ressource(s) répondant sur le serveur. Chaque chemin accessible agrandit la "
                           "surface d'attaque ; vérifiez que les pages d'administration, sauvegardes et fichiers de "
                           "configuration ne sont pas exposés publiquement.",
                           "Retirer de la racine web les ressources qui n'ont pas à être publiques, protéger les "
                           "interfaces d'administration (authentification, liste d'IP) et renvoyer 404 pour le reste.",
                           details=found[:60],
                           evidence="\n".join(f"{f['Code']}  /{p}" for f, p in ((f, f['Chemin'].lstrip('/')) for f in found[:60])),
                           url=base + "/"))
    if challenged:
        out.append(Finding("DISC-CHALLENGE", "Découverte limitée par une page de défi anti-bot", "info", CAT,
                           f"Le serveur a répondu par une page de défi anti-bot à {challenged} requête(s) de découverte. "
                           "Ces chemins n'ont pas pu être vérifiés.",
                           "Relancez avec un débit plus faible (--rate 1) ou autorisez l'IP du scanner dans le pare-feu applicatif.",
                           url=base + "/"))
    return out
