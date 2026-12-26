"""Énumération des sous-domaines du domaine autorisé et détection de prise de contrôle (subdomain takeover).

Trois sources, strictement limitées au domaine de la cible (jamais de balayage d'Internet) :
  1. Passive  : journaux de transparence des certificats (crt.sh) — aucune requête vers la cible.
  2. DNS      : résolution d'une liste intégrée de préfixes courants (www, mail, dev, staging, admin…).
  3. Existant : les noms déjà vus pendant l'exploration restent dans le périmètre de l'hôte scanné.

Pour chaque sous-domaine vivant, une sonde HTTP légère (une requête) relève le code et la bannière
« Server ». Un sous-domaine dont l'enregistrement CNAME pointe vers un service tiers qui ne revendique
plus le nom (bucket S3 supprimé, page GitHub absente…) est signalé comme vulnérable à une prise de
contrôle : un attaquant peut alors réenregistrer la ressource et héberger du contenu sous votre nom.

Toutes les sources sont surchargeables via les options (tests hors ligne) :
  options["crtsh_names"]  -> liste de noms (court-circuite crt.sh)
  options["dns_zone"]     -> {nom: {"A": [...], "CNAME": "..."}} (court-circuite le résolveur DNS)
  options["http_probe"]   -> {nom: {"status": int, "server": str, "body": str, "scheme": "https"}}
  options["subdomain_wordlist"] -> liste de préfixes (court-circuite la liste intégrée)
"""
from __future__ import annotations

import ipaddress
import json
import re
import socket

from ..models import Finding

CAT = "Sous-domaines"

# Préfixes les plus courants (profils non-deep). Un balayage ciblé, pas une force brute massive.
COMMON_LABELS = [
    "www", "mail", "webmail", "smtp", "imap", "pop", "ns1", "ns2", "mx", "ftp", "sftp",
    "api", "api-dev", "dev", "test", "testing", "staging", "stage", "preprod", "uat", "qa",
    "admin", "administrator", "panel", "cpanel", "dashboard", "console", "manage", "portal",
    "app", "apps", "mobile", "m", "beta", "demo", "sandbox", "old", "new", "backup", "bak",
    "vpn", "remote", "gateway", "gw", "proxy", "git", "gitlab", "jenkins", "ci", "build",
    "jira", "confluence", "wiki", "docs", "blog", "shop", "store", "cdn", "assets", "static",
    "img", "images", "media", "files", "download", "uploads", "db", "database", "sql",
    "phpmyadmin", "pma", "adminer", "monitor", "grafana", "kibana", "status", "health",
    "internal", "intranet", "corp", "secure", "login", "auth", "sso", "id", "accounts",
    "ns", "dns", "mx1", "mx2", "autodiscover", "autoconfig", "lyncdiscover", "sip",
]
# Préfixes supplémentaires explorés uniquement en mode approfondi (deep).
DEEP_LABELS = [
    "dev2", "test2", "api2", "api-v1", "api-v2", "ws", "websocket", "mqtt", "node1", "node2",
    "s3", "storage", "minio", "registry", "docker", "harbor", "nexus", "artifactory", "sonar",
    "prometheus", "alertmanager", "elastic", "logstash", "splunk", "zabbix", "nagios", "cacti",
    "owa", "exchange", "mail1", "mail2", "relay", "mailgun", "sendgrid", "newsletter", "mautic",
    "support", "help", "helpdesk", "ticket", "crm", "erp", "billing", "invoice", "pay", "payment",
    "staging-api", "dev-api", "preprod-api", "qa-api", "stg", "prd", "prod", "live", "www2", "web",
    "vpn2", "remote2", "rdp", "ssh", "bastion", "jump", "citrix", "vdi", "cloud", "aws", "azure",
    "k8s", "kube", "rancher", "portainer", "traefik", "ingress", "edge", "lb", "lb1", "lb2",
]

# Signatures de prise de contrôle : (motif attendu dans le CNAME, signature « ressource non revendiquée » dans le corps, service).
TAKEOVER_FINGERPRINTS = [
    (r"\.github\.io", r"There isn't a GitHub Pages site here|For root URLs.*must be configured", "GitHub Pages"),
    (r"\.herokudns\.com|\.herokuapp\.com", r"No such app|herokucdn\.com/error-pages/no-such-app", "Heroku"),
    (r"\.s3[.-].*amazonaws\.com|\.s3\.amazonaws\.com", r"NoSuchBucket|The specified bucket does not exist", "Amazon S3"),
    (r"\.cloudfront\.net", r"Bad request|ERROR: The request could not be satisfied", "CloudFront"),
    (r"\.azurewebsites\.net|\.cloudapp\.net|\.trafficmanager\.net", r"404 Web Site not found|This web app has been stopped", "Azure"),
    (r"\.ghost\.io", r"The thing you were looking for is no longer here", "Ghost"),
    (r"\.fastly\.net", r"Fastly error: unknown domain", "Fastly"),
    (r"\.pantheonsite\.io", r"The gods are wise.*404 error unknown site", "Pantheon"),
    (r"\.wpengine\.com", r"The site you were looking for couldn't be found", "WP Engine"),
    (r"\.zendesk\.com", r"Help Center Closed|this help center no longer exists", "Zendesk"),
    (r"\.readthedocs\.io", r"unknown to Read the Docs", "Read the Docs"),
    (r"\.netlify\.(app|com)", r"Not Found - Request ID|no such app", "Netlify"),
    (r"\.surge\.sh", r"project not found", "Surge.sh"),
    (r"\.bitbucket\.io", r"Repository not found", "Bitbucket"),
    (r"\.shopify\.com|\.myshopify\.com", r"Sorry, this shop is currently unavailable", "Shopify"),
]

# Préfixes qui trahissent un environnement interne / hors production exposé publiquement.
SENSITIVE_RE = re.compile(
    r"^(dev|dev-|test|testing|staging|stage|preprod|uat|qa|sandbox|demo|beta|old|bak|backup|internal|intranet|"
    r"corp|git|gitlab|jenkins|ci|build|jira|confluence|phpmyadmin|pma|adminer|grafana|kibana|prometheus|"
    r"alertmanager|elastic|zabbix|nagios|vpn|remote|rdp|ssh|bastion|jump|portainer|rancher|nexus|artifactory|"
    r"sonar|registry|harbor|db|database|sql|admin|administrator|console|manage)([.-]|$)", re.I)


def _apex(host: str) -> str:
    """Domaine à énumérer : l'hôte de la cible sans un éventuel « www. » de tête."""
    h = (host or "").strip(".").lower()
    try:
        ipaddress.ip_address(h)
        return ""  # une adresse IP n'a pas de sous-domaines à énumérer
    except ValueError:
        pass
    return h[4:] if h.startswith("www.") else h


def _resolve(name: str, zone: dict | None) -> dict | None:
    """Renvoie {"A": [...], "CNAME": str|""} si le nom résout, sinon None. `zone` court-circuite le DNS réel (tests)."""
    if zone is not None:
        rec = zone.get(name)
        if rec is None:
            return None
        return {"A": list(rec.get("A", [])), "CNAME": rec.get("CNAME", "") or ""}
    try:
        import dns.resolver
        import dns.exception
    except Exception:
        return None
    a, cname = [], ""
    try:
        for r in dns.resolver.resolve(name, "CNAME", lifetime=5):
            cname = r.to_text().rstrip(".")
            break
    except Exception:
        pass
    try:
        for r in dns.resolver.resolve(name, "A", lifetime=5):
            a.append(r.to_text())
    except dns.exception.DNSException:
        pass
    except Exception:
        pass
    if not a and not cname:
        return None
    return {"A": a, "CNAME": cname}


def _crtsh(domain: str, names_hook) -> tuple[list[str], str | None]:
    """Noms issus des journaux de transparence des certificats. names_hook court-circuite le réseau (tests)."""
    if names_hook is not None:
        return sorted({n.strip().lower() for n in names_hook if n.strip()}), None
    try:
        import requests
        r = requests.get(f"https://crt.sh/?q=%25.{domain}&output=json",
                         headers={"User-Agent": "WebScan (authorized subdomain enumeration)"}, timeout=20)
        if r.status_code != 200:
            return [], f"crt.sh a répondu HTTP {r.status_code}"
        data = json.loads(r.text)
    except Exception as exc:
        return [], f"crt.sh injoignable ({exc.__class__.__name__})"
    names: set[str] = set()
    for row in data if isinstance(data, list) else []:
        for n in str(row.get("name_value", "")).splitlines():
            n = n.strip().lower().lstrip("*.")
            if n.endswith("." + domain) or n == domain:
                names.add(n)
    return sorted(names), None


def _http_probe(name: str, scheme: str, hook: dict | None) -> dict | None:
    """Une requête HTTP(S) légère : code, bannière Server et début de corps (pour la détection de takeover)."""
    if hook is not None:
        p = hook.get(name)
        return dict(p) if p else None
    try:
        import requests
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        r = requests.get(f"{scheme}://{name}/", timeout=8, verify=False, allow_redirects=False,
                         headers={"User-Agent": "WebScan/0.6 (authorized subdomain enumeration)"})
        return {"status": r.status_code, "server": r.headers.get("Server", ""),
                "scheme": scheme, "body": r.text[:4000]}
    except Exception:
        return None


def _takeover(cname: str, body: str) -> str | None:
    if not cname:
        return None
    for cname_re, body_re, service in TAKEOVER_FINGERPRINTS:
        if re.search(cname_re, cname, re.I) and re.search(body_re, body or "", re.I):
            return service
    return None


def run(ctx) -> list[Finding]:
    domain = _apex(ctx.host)
    if not domain:
        return []
    opts = ctx.options
    deep = bool(opts.get("deep"))
    zone = opts.get("dns_zone")           # court-circuit DNS (tests)
    http_hook = opts.get("http_probe")    # court-circuit HTTP (tests)
    scheme = "https" if ctx.is_https else "http"

    # 1) Collecte des candidats : passif (crt.sh) + liste de préfixes + hôte cible lui-même.
    passive, crt_note = _crtsh(domain, opts.get("crtsh_names"))
    labels = list(opts.get("subdomain_wordlist") or (COMMON_LABELS + DEEP_LABELS if deep else COMMON_LABELS))
    candidates = {domain} | {f"{l}.{domain}" for l in labels} | set(passive)
    candidates |= {domain}  # apex toujours testé
    # Limite de sécurité : on ne dépasse jamais quelques centaines de noms, tous sous le domaine autorisé.
    cap = 600 if deep else 300
    candidates = {c for c in candidates if c.endswith(domain)}
    ordered = sorted(candidates)[:cap]

    # 2) Résolution DNS.
    live: list[dict] = []
    for name in ordered:
        rec = _resolve(name, zone)
        if rec:
            live.append({"name": name, **rec})

    out: list[Finding] = []
    if not live:
        note = f" {crt_note}." if crt_note else ""
        out.append(Finding("SUBDO-NONE", "Aucun sous-domaine résolu", "info", CAT,
                           f"Aucun sous-domaine de {domain} n'a pu être résolu via les sources interrogées.{note}",
                           "", location=f"Domaine {domain}"))
        return out

    # 3) Sonde HTTP + analyses (takeover, environnements sensibles).
    rows: list[dict] = []
    sensitive: list[str] = []
    max_probe = 80 if deep else 40
    for i, entry in enumerate(live):
        name, cname = entry["name"], entry["CNAME"]
        probe = _http_probe(name, scheme, http_hook) if i < max_probe else None
        status = probe.get("status") if probe else None
        server = (probe.get("server") if probe else "") or ""
        target = cname or (entry["A"][0] if entry["A"] else "")
        http_cell = (f"HTTP {status}" + (f" · {server[:40]}" if server else "")) if status else "—"
        rows.append({"Sous-domaine": name, "Pointe vers": (cname + " (CNAME)") if cname else target, "HTTP": http_cell})

        svc = _takeover(cname, probe.get("body", "") if probe else "")
        if svc:
            out.append(Finding("SUBDO-TAKEOVER", f"Prise de contrôle de sous-domaine possible ({name})", "high", CAT,
                               f"Le sous-domaine {name} possède un enregistrement CNAME vers {svc} ({cname}), mais ce "
                               f"service ne revendique plus la ressource (réponse « non trouvé » caractéristique). "
                               "Un attaquant peut réenregistrer la ressource chez le fournisseur et héberger du contenu "
                               "sous votre nom de domaine (hameçonnage crédible, vol de cookies si le domaine est partagé).",
                               f"Supprimez l'enregistrement DNS {name} s'il n'est plus utilisé, ou recréez la ressource "
                               f"correspondante chez {svc}. Faites un inventaire régulier des CNAME pointant vers des services tiers.",
                               evidence=f"{name}  CNAME  {cname}  →  {svc} : ressource non revendiquée",
                               location=f"Enregistrement DNS CNAME de {name}", url=f"{scheme}://{name}/"))
        if name != domain and SENSITIVE_RE.match(name[: -(len(domain) + 1)] if name.endswith("." + domain) else name):
            if status and status < 500 and status not in (0,):
                sensitive.append(f"{name} ({http_cell})")

    # 4) Récapitulatif des sous-domaines vivants.
    sens_hint = any(SENSITIVE_RE.match(r["Sous-domaine"][: -(len(domain) + 1)]) for r in rows if r["Sous-domaine"].endswith("." + domain))
    out.append(Finding("SUBDO-FOUND", f"{len(live)} sous-domaine(s) actif(s) découvert(s)",
                       "low" if sens_hint else "info", CAT,
                       f"L'énumération (transparence des certificats + {len(labels)} préfixes DNS) a trouvé "
                       f"{len(live)} nom(s) actif(s) sous {domain}. Chaque sous-domaine exposé agrandit la surface "
                       "d'attaque et doit faire l'objet des mêmes contrôles que le site principal.",
                       "Recensez les sous-domaines publics, retirez ceux qui ne servent plus (et leurs enregistrements "
                       "DNS), et placez les environnements internes (dev, staging, administration) derrière un VPN ou un filtrage par IP.",
                       details=rows[:120],
                       evidence="\n".join(r["Sous-domaine"] + "  →  " + r["Pointe vers"] for r in rows[:120]),
                       location=f"Zone DNS du domaine {domain}", url=f"{scheme}://{domain}/"))

    if sensitive:
        out.append(Finding("SUBDO-SENSITIVE", "Environnements internes ou hors production exposés", "medium", CAT,
                           "Des sous-domaines au nom évocateur d'un environnement interne, de développement, de "
                           "pré-production ou d'administration répondent publiquement. Ces environnements sont souvent "
                           "moins protégés (mots de passe par défaut, données réelles, versions non à jour) et "
                           "constituent une cible de choix.",
                           "Rendez ces environnements inaccessibles depuis Internet : VPN, filtrage par IP, ou "
                           "authentification forte. Ne mettez jamais de données de production sur un environnement de test.",
                           evidence="\n".join(sensitive[:40]), location=f"Domaine {domain}"))

    if crt_note:
        out.append(Finding("SUBDO-PASSIVE-NOTE", "Source passive partielle (crt.sh)", "info", CAT,
                           f"La source passive n'a pas pu être pleinement interrogée : {crt_note}. L'énumération s'est "
                           "appuyée sur le DNS et l'exploration ; des sous-domaines peuvent manquer.",
                           "Relancez le scan avec un accès réseau à crt.sh pour une couverture passive complète.",
                           location=f"Domaine {domain}"))
    return out
