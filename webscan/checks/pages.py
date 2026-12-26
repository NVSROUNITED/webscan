"""Pages sensibles : sont-elles exposées, et sont-elles correctement sécurisées ?

Contrairement à la découverte de contenu (qui dresse la liste des chemins qui répondent), ce module se
concentre sur un petit ensemble de pages que l'on reconnaît et dont on attend une protection : interfaces
d'administration, connexion, inscription, compte, tableaux de bord, outils de gestion de base de données,
dossiers de sauvegarde, dépôts de code… Pour chacune, il rend un verdict clair :

  - Exposée ?           code HTTP (200 présente, 401/403 protégée, redirection vers la connexion…)
  - Servie en HTTPS ?   la page transite-t-elle en clair ?
  - Protégée ?          authentification exigée (401/403, redirection connexion, formulaire de connexion) ?
  - Fuite ?             la page révèle-t-elle un listing de répertoire, une trace d'erreur ou un secret ?

Requêtes GET uniquement, dans le périmètre de l'hôte autorisé. Aucune soumission de formulaire, aucune
tentative d'authentification.
"""
from __future__ import annotations

import re
import uuid

from ..http import read_tolerant
from ..models import Finding
from .exposure import is_challenge

CAT = "Pages sensibles"

# (chemin, étiquette lisible, type) ; type pilote la sévérité du verdict.
#   admin  : interface d'administration / gestion (doit être protégée ET non exposée au public)
#   auth   : page de connexion / compte (doit être en HTTPS, limiter les tentatives)
#   data   : dossier/fichier de données (ne doit normalement pas être public)
#   public : page d'ordinaire publique (contact, à-propos…) — vérifiée surtout pour les fuites
PAGES = [
    ("/admin", "Administration", "admin"), ("/admin/", "Administration", "admin"),
    ("/administrator/", "Administration (Joomla)", "admin"), ("/wp-admin/", "Administration WordPress", "admin"),
    ("/wp-login.php", "Connexion WordPress", "auth"), ("/user/login", "Connexion (Drupal)", "auth"),
    ("/login", "Connexion", "auth"), ("/signin", "Connexion", "auth"), ("/account", "Compte", "auth"),
    ("/register", "Inscription", "auth"), ("/signup", "Inscription", "auth"), ("/password/reset", "Réinitialisation de mot de passe", "auth"),
    ("/dashboard", "Tableau de bord", "admin"), ("/panel", "Panneau de contrôle", "admin"),
    ("/manager/html", "Tomcat Manager", "admin"), ("/console", "Console", "admin"),
    ("/phpmyadmin/", "phpMyAdmin", "admin"), ("/adminer.php", "Adminer", "admin"), ("/cpanel", "cPanel", "admin"),
    ("/.git/", "Dépôt Git", "data"), ("/.svn/", "Dépôt SVN", "data"), ("/backup/", "Sauvegardes", "data"),
    ("/backups/", "Sauvegardes", "data"), ("/uploads/", "Fichiers téléversés", "data"), ("/files/", "Fichiers", "data"),
    ("/config/", "Configuration", "data"), ("/logs/", "Journaux", "data"), ("/.env", "Variables d'environnement", "data"),
    ("/contact", "Contact", "public"), ("/about", "À propos", "public"), ("/sitemap.xml", "Plan du site", "public"),
]
DEEP_PAGES = [
    ("/admin.php", "Administration", "admin"), ("/administrator", "Administration", "admin"),
    ("/auth/login", "Connexion", "auth"), ("/users/sign_in", "Connexion (Devise)", "auth"),
    ("/webadmin/", "Administration", "admin"), ("/management/", "Gestion", "admin"), ("/control/", "Contrôle", "admin"),
    ("/pma/", "phpMyAdmin", "admin"), ("/dbadmin/", "Administration BDD", "admin"), ("/grafana/", "Grafana", "admin"),
    ("/kibana/", "Kibana", "admin"), ("/jenkins/", "Jenkins", "admin"), ("/gitlab/", "GitLab", "admin"),
    ("/old/", "Ancienne version", "data"), ("/tmp/", "Temporaire", "data"), ("/private/", "Privé", "data"),
    ("/api/admin", "API d'administration", "admin"), ("/profile", "Profil", "auth"), ("/settings", "Paramètres", "admin"),
]

PASSWORD_FIELD = re.compile(r'type\s*=\s*["\']?password', re.I)
LOGIN_HINT = re.compile(r"(connexion|se connecter|mot de passe|identifiant|log\s*in|sign\s*in|username|password|authentifi)", re.I)
LEAK_SIGNS = [
    (re.compile(r"<title>\s*Index of /|Directory listing for|\[To Parent Directory\]", re.I), "listing de répertoire"),
    (re.compile(r"Traceback \(most recent call last\)|Fatal error|Stack trace:|Exception in thread|System\.\w+Exception|Warning</b>:", re.I), "trace d'erreur technique"),
    (re.compile(r"DB_PASSWORD|aws_access_key_id|BEGIN [A-Z ]*PRIVATE KEY|-----BEGIN RSA|AKIA[0-9A-Z]{16}", re.I), "secret / identifiant"),
    (re.compile(r"phpinfo\(\)|PHP Version \d", re.I), "phpinfo()"),
]
# chemins pour lesquels une réponse 200 est, en soi, une fuite (données qui ne devraient pas être publiques)
DATA_EXPOSED_BAD = True


def _signature(ctx, base):
    try:
        r = ctx.client.get(f"{base}/{uuid.uuid4().hex}-{uuid.uuid4().hex}", allow_redirects=False)
        return r.status_code, len(r.content)
    except Exception:
        return None, None


def run(ctx) -> list[Finding]:
    base = f"{ctx.parsed.scheme}://{ctx.parsed.netloc}"
    https = ctx.is_https
    pages = list(PAGES) + (DEEP_PAGES if ctx.options.get("deep") else [])
    s_code, s_len = _signature(ctx, base)

    rows: list[dict] = []
    unprotected: list[str] = []   # pages sensibles ouvertes sans protection -> élevé
    cleartext: list[str] = []     # pages d'authentification/admin servies en clair (HTTP) -> élevé
    leaks: list[str] = []         # pages qui divulguent une information sensible -> moyen/élevé
    challenged = 0
    seen = set()

    for path, label, kind in pages:
        if path in seen:
            continue
        seen.add(path)
        url = base + path
        try:
            r = ctx.client.get(url, allow_redirects=False, stream=True)
            body = read_tolerant(r, 65536) if r.status_code == 200 else b""
            r.close()
        except Exception:
            continue
        code = r.status_code
        text = body.decode("utf-8", "replace")

        if code == 200 and is_challenge(text):
            challenged += 1
            continue
        # Page inexistante / soft-404 -> on ignore.
        if code == 404:
            continue
        if code == 200 and s_code == 200 and s_len is not None and abs(len(r.content) - s_len) < 64:
            continue
        if code in (301, 302, 303, 307, 308):
            loc = r.headers.get("Location", "")
            to_login = bool(re.search(r"/(login|signin|connexion|auth|sso|account|wp-login)", loc, re.I))
            # une redirection hors de la page sensible (vers la connexion ou l'accueil) = plutôt protégée
            etat = "redirige vers la connexion" if to_login else f"redirige ({code})"
            protege = "oui (redirection connexion)" if to_login else "redirection"
            verdict = "OK" if to_login else "à vérifier"
            rows.append({"Page": f"{label} ({path})", "État": etat, "HTTPS": "oui" if https else "NON",
                         "Protégée": protege, "Verdict": verdict})
            if not https and kind in ("auth", "admin"):
                cleartext.append(f"{path} ({label})")
            continue
        if code not in (200, 401, 403, 500):
            continue

        # Détection de protection par authentification.
        has_login_form = bool(PASSWORD_FIELD.search(text) or (LOGIN_HINT.search(text) and "<form" in text.lower()))
        if code in (401, 403):
            protege, protege_ok = "oui (HTTP %d)" % code, True
            etat = "protégée"
        elif code == 500:
            protege, protege_ok, etat = "—", False, "erreur serveur (500)"
        elif has_login_form:
            protege, protege_ok, etat = "oui (formulaire de connexion)", True, "présente (connexion)"
        else:
            protege, protege_ok, etat = "NON", False, "présente, accès libre"

        # Fuite d'information ?
        leak_reason = ""
        if code in (200, 500):
            for rx, why in LEAK_SIGNS:
                if rx.search(text):
                    leak_reason = why
                    break

        verdict = "OK"
        if leak_reason:
            verdict = f"à sécuriser — divulgue : {leak_reason}"
            leaks.append(f"{path} ({label}) : {leak_reason}")
        elif kind == "data" and code == 200 and not protege_ok:
            verdict = "à sécuriser — données exposées publiquement"
            unprotected.append(f"{path} ({label}) : accessible sans authentification")
        elif kind in ("admin",) and code == 200 and not protege_ok:
            verdict = "à sécuriser — administration sans authentification"
            unprotected.append(f"{path} ({label}) : interface d'administration ouverte")
        elif kind in ("auth", "admin") and not https:
            verdict = "à sécuriser — page non chiffrée (HTTP)"
            cleartext.append(f"{path} ({label})")
        elif kind == "public" and not protege_ok:
            verdict = "OK (page publique)"

        rows.append({"Page": f"{label} ({path})", "État": etat, "HTTPS": "oui" if https else "NON",
                     "Protégée": protege, "Verdict": verdict})

    out: list[Finding] = []
    if not rows:
        return out

    # Finding de synthèse (toujours présent) : le tableau « page par page ».
    nb_bad = len(unprotected) + len(cleartext) + len(leaks)
    out.append(Finding("PAGE-REVIEW", f"Revue des pages sensibles ({len(rows)} vérifiée(s), {nb_bad} à sécuriser)",
                       "low" if nb_bad else "info", CAT,
                       f"{len(rows)} page(s) sensible(s) ont été vérifiées sur {base}. Pour chacune, le tableau indique "
                       "si elle est exposée, servie en HTTPS, protégée par authentification, et si elle divulgue une "
                       "information. Les problèmes précis sont détaillés dans les constats ci-dessous.",
                       "Toute page d'administration ou de données doit exiger une authentification et n'être joignable "
                       "que par les personnes autorisées ; toute page de connexion doit être servie en HTTPS.",
                       details=rows, location=f"Site {base}",
                       evidence="\n".join(f"{r['Verdict']:<48} {r['Page']}" for r in rows)))

    if unprotected:
        out.append(Finding("PAGE-UNPROTECTED", "Pages sensibles accessibles sans authentification", "high", CAT,
                           "Des pages d'administration ou des dossiers de données répondent publiquement sans exiger "
                           "d'authentification : un visiteur anonyme peut y accéder directement.",
                           "Exigez une authentification sur ces pages (et idéalement un filtrage par IP ou un VPN pour "
                           "l'administration). Retirez de la racine web les dossiers de données qui n'ont rien à y faire.",
                           evidence="\n".join(unprotected[:40]), location=f"Site {base}", url=base + "/"))

    if leaks:
        out.append(Finding("PAGE-LEAK", "Pages divulguant des informations sensibles", "high", CAT,
                           "Certaines pages exposent un listing de répertoire, une trace d'erreur technique ou un secret, "
                           "ce qui renseigne un attaquant sur votre infrastructure ou lui livre directement des identifiants.",
                           "Désactivez le listing de répertoires, affichez des pages d'erreur génériques (mode debug off) "
                           "et retirez tout secret du contenu servi.",
                           evidence="\n".join(leaks[:40]), location=f"Site {base}", url=base + "/"))

    if cleartext:
        out.append(Finding("PAGE-CLEARTEXT", "Pages d'authentification servies en clair (HTTP)", "high", CAT,
                           "Des pages de connexion ou d'administration sont accessibles en HTTP non chiffré : les "
                           "identifiants saisis peuvent être interceptés sur le réseau.",
                           "Servez tout le site en HTTPS, redirigez HTTP vers HTTPS et activez HSTS.",
                           evidence="\n".join(cleartext[:40]), location=f"Site {base}", url=base + "/"))

    if challenged:
        out.append(Finding("PAGE-CHALLENGE", "Revue limitée par une page de défi anti-bot", "info", CAT,
                           f"Le serveur a renvoyé une page de défi anti-bot à {challenged} requête(s) : ces pages n'ont "
                           "pas pu être évaluées.",
                           "Relancez avec un débit plus faible (--rate 1) ou autorisez l'IP du scanner.",
                           location=f"Site {base}"))
    return out
