"""Base locale des vulnérabilités des serveurs web et composants serveur.

Chaque entrée indique le composant touché, la première version vulnérable (introduced) et les versions
corrigées par branche (fixed). Sources : avis de sécurité officiels de chaque éditeur (liens ci-dessous),
état des connaissances à la date de la version de WebScan. La base est complétée en ligne par l'API NVD
du NIST lorsque le réseau le permet (voir server.py).
"""
from __future__ import annotations

import re

# Sévérités : critical, high, medium, low
PRODUCTS: dict[str, dict] = {
    "nginx": {
        "label": "nginx",
        "cpe": ["cpe:2.3:a:f5:nginx", "cpe:2.3:a:nginx:nginx"],
        "advisories": "https://nginx.org/en/security_advisories.html",
        "latest": "branche stable la plus récente (1.28.x ou plus) ou mainline (1.29.x ou plus)",
        "branch_parts": 2,
        "vulns": [
            ("CVE-2025-53859", "low", "ngx_mail_smtp_module (proxy mail, authentification « none »)", "Divulgation de mémoire du processus worker lors de l'authentification SMTP.", "0.7.22", ["1.29.1", "1.28.1"]),
            ("CVE-2025-23419", "medium", "Module SSL (réutilisation de session TLS 1.3 / tickets)", "Contournement de l'authentification par certificat client entre serveurs virtuels partageant le même certificat.", "1.11.4", ["1.27.4", "1.26.3"]),
            ("CVE-2024-7347", "medium", "ngx_http_mp4_module", "Lecture hors limites avec un fichier MP4 spécialement conçu (arrêt du worker, fuite mémoire).", "1.5.13", ["1.27.1", "1.26.2"]),
            ("CVE-2024-32760", "high", "Module HTTP/3 (QUIC)", "Corruption mémoire / arrêt du worker via des requêtes HTTP/3 malveillantes (aussi CVE-2024-31079, CVE-2024-35200, CVE-2024-34161).", "1.25.0", ["1.27.0", "1.26.1"]),
            ("CVE-2024-24989", "high", "Module HTTP/3 (QUIC)", "Déréférencement de pointeur nul / use-after-free via QUIC (aussi CVE-2024-24990).", "1.25.0", ["1.25.4"]),
            ("CVE-2022-41741", "high", "ngx_http_mp4_module", "Corruption mémoire avec un fichier MP4 conçu (aussi CVE-2022-41742, divulgation mémoire).", "1.1.3", ["1.23.2", "1.22.1"]),
            ("CVE-2021-23017", "high", "Résolveur DNS (directive resolver)", "Écrasement d'un octet en mémoire via une réponse DNS forgée : plantage, exécution de code possible.", "0.6.18", ["1.21.0", "1.20.1"]),
            ("CVE-2019-9511", "high", "Module HTTP/2", "Déni de service par consommation CPU/mémoire (Data Dribble, Resource Loop, Zero-Length Headers : CVE-2019-9511/9513/9516).", "1.9.5", ["1.17.3", "1.16.1"]),
            ("CVE-2018-16843", "high", "Module HTTP/2 et ngx_http_mp4_module", "Consommation excessive de mémoire/CPU (CVE-2018-16843/16844) et divulgation mémoire mp4 (CVE-2018-16845).", "1.1.3", ["1.15.6", "1.14.1"]),
            ("CVE-2017-7529", "high", "Filtre range (ngx_http_range_filter_module)", "Dépassement d'entier : fuite de mémoire, potentiellement de données sensibles du cache.", "0.5.6", ["1.13.3", "1.12.1"]),
        ],
        "eol_below": None,
    },
    "apache": {
        "label": "Apache httpd",
        "cpe": ["cpe:2.3:a:apache:http_server"],
        "advisories": "https://httpd.apache.org/security/vulnerabilities_24.html",
        "latest": "dernière version 2.4.x publiée sur httpd.apache.org",
        "branch_parts": 2,
        "vulns": [
            ("CVE-2025-54090", "medium", "mod_rewrite (RewriteCond expr)", "Régression de 2.4.64 : les conditions « RewriteCond expr » sont toujours vraies, des règles d'accès peuvent être contournées.", "2.4.64", ["2.4.65"]),
            ("CVE-2025-23048", "high", "mod_ssl (reprise de session TLS 1.3)", "Contournement du contrôle d'accès entre hôtes virtuels utilisant des certificats clients différents.", "2.4.35", ["2.4.64"]),
            ("CVE-2025-49812", "high", "mod_ssl (SSLEngine optional / mise à niveau TLS)", "Désynchronisation permettant un détournement de session HTTP par un attaquant en position d'interception.", "2.4.0", ["2.4.64"]),
            ("CVE-2025-53020", "high", "mod_http2", "Déni de service par épuisement mémoire avec des requêtes HTTP/2 conçues.", "2.4.17", ["2.4.64"]),
            ("CVE-2024-43394", "high", "mod_rewrite / ap_expr (Windows)", "SSRF : fuite de hachages NTLM vers un serveur malveillant via des chemins UNC (serveurs Windows).", "2.4.0", ["2.4.64"]),
            ("CVE-2024-43204", "medium", "mod_headers + mod_proxy", "SSRF possible si mod_headers modifie Content-Type à partir de valeurs de la requête.", "2.4.0", ["2.4.64"]),
            ("CVE-2024-42516", "high", "Cœur httpd (en-tête Content-Type)", "Fractionnement de réponse HTTP (HTTP response splitting).", "2.4.0", ["2.4.64"]),
            ("CVE-2024-40725", "high", "Cœur httpd / AddType (gestionnaires hérités)", "Divulgation du code source de scripts (ex. PHP) servis comme texte.", "2.4.60", ["2.4.62"]),
            ("CVE-2024-40898", "high", "mod_rewrite (Windows, contexte serveur)", "SSRF : fuite de hachages NTLM vers un serveur malveillant.", "2.4.0", ["2.4.62"]),
            ("CVE-2024-38475", "critical", "mod_rewrite (échappement des substitutions)", "Les substitutions peuvent mapper des URL vers des emplacements du système de fichiers non prévus : exécution de code ou divulgation de source.", "2.4.0", ["2.4.60"]),
            ("CVE-2024-38476", "critical", "Cœur httpd (en-têtes des applications backend)", "Des en-têtes de réponse malveillants d'une application backend peuvent déclencher une SSRF locale ou une divulgation d'informations.", "2.4.0", ["2.4.60"]),
            ("CVE-2024-38474", "critical", "mod_rewrite (encodage des points d'interrogation)", "Exécution de scripts dans des répertoires non prévus / divulgation de code source.", "2.4.0", ["2.4.60"]),
            ("CVE-2024-38477", "high", "mod_proxy", "Déréférencement de pointeur nul : arrêt du serveur via une requête malveillante.", "2.4.0", ["2.4.60"]),
            ("CVE-2024-27316", "high", "mod_http2 (trames CONTINUATION)", "Déni de service par épuisement mémoire (HTTP/2 CONTINUATION flood).", "2.4.17", ["2.4.59"]),
            ("CVE-2023-25690", "critical", "mod_proxy + RewriteRule/ProxyPassMatch", "Contrebande de requêtes HTTP (request smuggling) : contournement des contrôles d'accès, empoisonnement de cache.", "2.4.0", ["2.4.56"]),
            ("CVE-2022-36760", "critical", "mod_proxy_ajp", "Contrebande de requêtes vers le serveur AJP backend.", "2.4.0", ["2.4.55"]),
            ("CVE-2022-31813", "critical", "mod_proxy (X-Forwarded-*)", "Contournement d'une authentification basée sur l'adresse IP côté backend.", "2.4.0", ["2.4.54"]),
            ("CVE-2022-23943", "critical", "mod_sed", "Écriture hors limites : écrasement de la mémoire du tas, exécution de code possible.", "2.4.0", ["2.4.53"]),
            ("CVE-2021-44790", "critical", "mod_lua (r:parsebody)", "Dépassement de tampon via un corps multipart conçu.", "2.4.0", ["2.4.52"]),
            ("CVE-2021-42013", "critical", "Cœur httpd (normalisation des chemins)", "Traversée de répertoires et exécution de code à distance si mod_cgi est actif (exploitée massivement).", "2.4.49", ["2.4.51"]),
            ("CVE-2021-40438", "critical", "mod_proxy (uri-path)", "SSRF : le serveur peut être forcé à relayer des requêtes vers un serveur arbitraire.", "2.4.0", ["2.4.49"]),
            ("CVE-2019-0211", "high", "Cœur httpd (MPM event/worker/prefork, scoreboard)", "Élévation de privilèges vers root depuis un processus enfant (scripts compromis).", "2.4.17", ["2.4.39"]),
        ],
        "eol_below": "2.4.0",
    },
    "php": {
        "label": "PHP",
        "cpe": ["cpe:2.3:a:php:php"],
        "advisories": "https://www.php.net/ChangeLog-8.php",
        "latest": "8.4.x ou 8.5.x (branches avec support actif, voir php.net/supported-versions)",
        "branch_parts": 2,
        "vulns": [
            ("CVE-2025-1220", "medium", "fsockopen / flux réseau (octet nul dans le nom d'hôte)", "Contournement de validation pouvant mener à une SSRF (avec CVE-2025-1735 pgsql et CVE-2025-6491 SOAP).", "5.0.0", ["8.4.10", "8.3.23", "8.2.29", "8.1.33"]),
            ("CVE-2025-1736", "medium", "Enveloppe de flux http:// (en-têtes)", "Injection d'en-têtes et mauvaise gestion des redirections (avec CVE-2025-1861, CVE-2025-1217).", "5.0.0", ["8.4.5", "8.3.19", "8.2.28", "8.1.32"]),
            ("CVE-2024-11236", "high", "Extensions ldap / pdo_firebird / dba", "Dépassement d'entier et écriture hors limites (avec CVE-2024-8932).", "5.0.0", ["8.3.14", "8.2.26", "8.1.31"]),
            ("CVE-2024-8926", "critical", "php-cgi (Windows)", "Contournement du correctif de CVE-2024-4577 : injection d'arguments, exécution de code à distance.", "5.0.0", ["8.3.12", "8.2.24", "8.1.30"]),
            ("CVE-2024-4577", "critical", "php-cgi (Windows, certaines pages de code)", "Injection d'arguments via la « meilleure correspondance » de caractères : exécution de code à distance (exploitée activement).", "5.0.0", ["8.3.8", "8.2.20", "8.1.29"]),
            ("CVE-2019-11043", "critical", "PHP-FPM derrière nginx (fastcgi_split_path_info)", "Dépassement de tampon : exécution de code à distance (exploit public).", "5.0.0", ["7.3.11", "7.2.24", "7.1.33"]),
        ],
        "eol_below": "8.2.0",
        "eol_note": "PHP 8.1 et antérieurs ne reçoivent plus de correctifs de sécurité ; PHP 8.2 arrive en fin de support le 31/12/2026.",
    },
    "openssl": {
        "label": "OpenSSL",
        "cpe": ["cpe:2.3:a:openssl:openssl"],
        "advisories": "https://openssl-library.org/news/vulnerabilities/",
        "latest": "3.5.x (LTS) ou plus récent",
        "branch_parts": 3,
        "vulns": [
            ("CVE-2024-12797", "high", "Authentification par clés publiques brutes (RPK, RFC 7250)", "Le serveur n'est pas authentifié correctement : attaque de l'homme du milieu possible.", "3.2.0", ["3.4.1", "3.3.3", "3.2.4"]),
            ("CVE-2023-0286", "high", "Traitement des noms X.400 (GENERAL_NAME)", "Confusion de type : lecture mémoire arbitraire ou déni de service.", "1.0.2", ["3.0.8", "1.1.1t"]),
            ("CVE-2022-3602", "high", "Vérification des certificats X.509 (punycode)", "Dépassement de tampon de 4 octets (avec CVE-2022-3786).", "3.0.0", ["3.0.7"]),
            ("CVE-2014-0160", "critical", "Extension TLS Heartbeat (Heartbleed)", "Lecture de la mémoire du serveur : clés privées, mots de passe, sessions.", "1.0.1", ["1.0.1g"]),
        ],
        "eol_below": "3.5.0",
        "eol_note": "OpenSSL 1.x est en fin de vie et les branches 3.0 à 3.4 ont atteint (ou atteignent) leur fin de support : seule la 3.5 LTS et les versions plus récentes sont maintenues.",
    },
    "tomcat": {
        "label": "Apache Tomcat",
        "cpe": ["cpe:2.3:a:apache:tomcat"],
        "advisories": "https://tomcat.apache.org/security.html",
        "latest": "dernière 11.0.x, 10.1.x ou 9.0.x",
        "branch_parts": 2,
        "vulns": [
            ("CVE-2025-24813", "critical", "Servlet par défaut (PUT partiel, écriture activée)", "Exécution de code à distance / divulgation via la désérialisation de sessions persistantes (exploitée activement).", "9.0.0", ["11.0.3", "10.1.35", "9.0.99"]),
            ("CVE-2024-56337", "high", "Compilation JSP (système de fichiers insensible à la casse)", "Condition de course TOCTOU menant à une exécution de code (correctif complet de CVE-2024-50379).", "9.0.0", ["11.0.3", "10.1.35", "9.0.99"]),
            ("CVE-2020-1938", "critical", "Connecteur AJP (Ghostcat)", "Lecture de fichiers de l'application et exécution de code si l'upload est possible.", "6.0.0", ["9.0.31", "8.5.51", "7.0.100"]),
        ],
        "eol_below": "9.0.0",
        "eol_note": "Tomcat 8.5 et antérieurs ne sont plus maintenus.",
    },
    "iis": {
        "label": "Microsoft IIS",
        "cpe": ["cpe:2.3:a:microsoft:internet_information_services"],
        "advisories": "https://msrc.microsoft.com/update-guide",
        "latest": "IIS 10 sur Windows Server 2019, 2022 ou 2025, à jour via Windows Update",
        "branch_parts": 2,
        "vulns": [],
        "eol_below": "10.0",
        "eol_note": "IIS 7.x et 8.x correspondent à Windows Server 2008 / 2012, qui ne reçoivent plus de correctifs de sécurité.",
    },
}

UPDATE_COMMANDS = {
    "nginx": [
        "Debian/Ubuntu : sudo apt update && sudo apt install --only-upgrade nginx  (dépôt officiel nginx.org recommandé pour une version récente)",
        "RHEL/Rocky/Alma/Fedora : sudo dnf upgrade nginx",
        "Docker : utiliser l'image nginx:stable et reconstruire le conteneur",
        "Windows : télécharger la dernière version sur https://nginx.org/en/download.html",
        "Puis : sudo nginx -t && sudo systemctl reload nginx",
    ],
    "apache": [
        "Debian/Ubuntu : sudo apt update && sudo apt install --only-upgrade apache2",
        "RHEL/Rocky/Alma/Fedora : sudo dnf upgrade httpd",
        "Docker : utiliser l'image httpd:2.4 la plus récente",
        "Windows : dernière version sur https://www.apachelounge.com/download/",
        "Puis : sudo apachectl configtest && sudo systemctl restart apache2 (ou httpd)",
    ],
    "php": [
        "Debian/Ubuntu : sudo apt update && sudo apt install --only-upgrade 'php*'  (dépôt ppa:ondrej/php pour les branches récentes)",
        "RHEL/Rocky/Alma : dépôt Remi, puis sudo dnf module switch-to php:remi-8.4 && sudo dnf upgrade",
        "Windows : https://windows.php.net/download/",
        "Puis redémarrer PHP-FPM / le serveur web, et masquer la version (expose_php = Off)",
    ],
    "openssl": [
        "Mettre à jour le paquet du système (libssl3 / openssl) : sudo apt install --only-upgrade openssl libssl3  ou  sudo dnf upgrade openssl",
        "Redémarrer tous les services qui utilisent OpenSSL (serveur web, PHP-FPM…)",
        "Si OpenSSL est embarqué (binaire compilé, conteneur), reconstruire avec une version maintenue",
    ],
    "tomcat": [
        "Télécharger la dernière version de votre branche sur https://tomcat.apache.org/ et remplacer l'installation en conservant conf/",
        "Désactiver le connecteur AJP s'il n'est pas utilisé et laisser readonly=true sur le servlet par défaut",
    ],
    "iis": [
        "Migrer vers Windows Server 2019/2022/2025 et appliquer les mises à jour Windows Update",
    ],
}


def parse_version(v: str) -> tuple:
    """'1.18.0' -> (1, 18, 0, 0) ; '1.0.1f' -> (1, 0, 1, 6) ; '9.0.0.M1' -> (9, 0, 0, 0)."""
    m = re.match(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?([a-z]{1,2})?", v.strip().lower())
    if not m:
        return (0, 0, 0, 0)
    letters = m.group(4) or ""
    suffix = sum((ord(c) - 96) * (27 ** i) for i, c in enumerate(reversed(letters)))
    return (int(m.group(1)), int(m.group(2) or 0), int(m.group(3) or 0), suffix)


def _branch(v: tuple, parts: int) -> tuple:
    return v[:parts]


def is_affected(version: str, introduced: str, fixed: list[str], branch_parts: int = 2) -> bool:
    v = parse_version(version)
    if v < parse_version(introduced):
        return False
    vb = _branch(v, branch_parts)
    same = [parse_version(f) for f in fixed if _branch(parse_version(f), branch_parts) == vb]
    if same:
        return v < min(same)
    # Aucune correction publiée pour cette branche : vulnérable si des branches plus récentes ont dû être corrigées.
    return any(_branch(parse_version(f), branch_parts) > vb for f in fixed)


def fixed_for(version: str, fixed: list[str], branch_parts: int = 2) -> str:
    v = parse_version(version)
    vb = _branch(v, branch_parts)
    same = [f for f in fixed if _branch(parse_version(f), branch_parts) == vb]
    if same:
        return same[0]
    above = sorted((f for f in fixed if parse_version(f) > v), key=parse_version)
    return above[0] if above else fixed[0]


def lookup(product: str, version: str) -> list[dict]:
    info = PRODUCTS.get(product)
    if not info or not version:
        return []
    out = []
    for cve, sev, component, desc, introduced, fixed in info["vulns"]:
        if is_affected(version, introduced, fixed, info["branch_parts"]):
            out.append({"cve": cve, "severity": sev, "component": component, "description": desc,
                        "fixed": fixed_for(version, fixed, info["branch_parts"]), "source": "base locale"})
    return out


def is_eol(product: str, version: str) -> bool:
    info = PRODUCTS.get(product)
    return bool(info and version and info.get("eol_below") and parse_version(version) < parse_version(info["eol_below"]))
