"""Identification du serveur web (et composants serveur) avec sa version, puis recherche des CVE.

Sources de détection : en-têtes (Server, X-Powered-By…), pages d'erreur (404, 400), résultats nmap -sV.
Pour chaque version identifiée : CVE connues, composant touché, version corrigée et commandes de mise à jour.
"""
from __future__ import annotations

import os
import re
import time
import uuid

import requests

from .. import vulndb
from ..models import SEVERITIES, Finding

CAT = "Serveur web et version"

PATTERNS = [
    ("nginx", r"nginx/(\d+\.\d+\.\d+)"),
    ("nginx", r"\bnginx\b()"),
    ("apache", r"Apache/(\d+\.\d+\.\d+)"),
    ("apache", r"Apache httpd (\d+\.\d+\.\d+)"),
    ("apache", r"\bApache\b(?![ -/]Tomcat|-Coyote)()"),
    ("tomcat", r"Apache Tomcat/(\d+\.\d+\.\d+)"),
    ("tomcat", r"Apache Tomcat (\d+\.\d+\.\d+)"),
    ("iis", r"Microsoft-IIS/(\d+\.\d+)"),
    ("iis", r"Microsoft IIS httpd (\d+\.\d+)"),
    ("php", r"PHP/(\d+\.\d+\.\d+)"),
    ("openssl", r"OpenSSL/(\d+\.\d+\.\d+[a-z]{0,2})"),
    ("litespeed", r"LiteSpeed(?:/(\d[\d.]*))?"),
    ("caddy", r"\bCaddy\b()"),
    ("cloudflare", r"\bcloudflare\b()"),
    ("gunicorn", r"gunicorn(?:/(\d[\d.]*))?"),
    ("express", r"\bExpress\b()"),
    ("openresty", r"openresty(?:/(\d[\d.]*))?"),
]
DISTRO = re.compile(r"\((Ubuntu|Debian|CentOS|Red Hat|Rocky|AlmaLinux|Fedora|Amazon|Raspbian|Win64|Win32|Unix)[^)]*\)", re.I)
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def _scan_text(text: str, where: str, found: dict, distro: list):
    for product, pat in PATTERNS:
        for m in re.finditer(pat, text, re.I):
            version = m.group(1) if m.lastindex else ""
            cur = found.get(product)
            if cur is None or (version and not cur["version"]):
                found[product] = {"product": product, "version": version or "", "where": [where]}
            elif where not in cur["where"] and (not version or version == cur["version"]):
                cur["where"].append(where)
    d = DISTRO.search(text)
    if d and d.group(1) not in distro:
        distro.append(d.group(1))


def detect(ctx) -> tuple[dict, list]:
    found: dict[str, dict] = {}
    distro: list[str] = []
    base = f"{ctx.parsed.scheme}://{ctx.parsed.netloc}"
    responses = []
    if ctx.home is not None:
        responses.append(("page d'accueil", ctx.home))
    probes = [] if ctx.options.get("passive") else [("page 404", f"{base}/{uuid.uuid4().hex}"), ("page d'erreur 400", f"{base}/%")]
    for label, url in probes:
        try:
            responses.append((label, ctx.client.get(url, allow_redirects=False)))
        except Exception:
            pass
    for label, r in responses:
        for name in ("Server", "X-Powered-By", "X-AspNet-Version", "X-Server", "Via"):
            val = r.headers.get(name)
            if val:
                _scan_text(val, f"en-tête {name} ({label})", found, distro)
        if r.status_code >= 400:
            # Pied de page des pages d'erreur par défaut : <center>nginx/1.18.0</center>, <address>Apache/2.4.41 ...</address>
            body = r.text[-4000:] if len(r.text) > 4000 else r.text
            _scan_text(re.sub(r"<[^>]+>", " ", body), f"{label} par défaut", found, distro)
    for svc in getattr(ctx, "services", []):
        if svc.get("port") == ctx.port:
            _scan_text(f"{svc.get('product', '')} {svc.get('version', '')}", f"nmap -sV (port {svc['port']})", found, distro)
    return found, distro


def nvd_lookup(product: str, version: str, log=print) -> list[dict] | None:
    """Interroge l'API NVD 2.0 pour une version précise. None si l'API est injoignable."""
    info = vulndb.PRODUCTS.get(product)
    if not info:
        return []
    headers = {}
    key = os.environ.get("NVD_API_KEY")
    if key:
        headers["apiKey"] = key
    results: dict[str, dict] = {}
    reached = False
    for cpe in info["cpe"]:
        params = {"cpeName": f"{cpe}:{version}:*:*:*:*:*:*:*", "resultsPerPage": 2000}
        try:
            r = requests.get(NVD_URL, params=params, headers=headers, timeout=25)
        except requests.RequestException as exc:
            log(f"  NVD injoignable : {exc.__class__.__name__}")
            continue
        if r.status_code == 404 or (r.ok and not r.content):
            reached = True
            continue
        if not r.ok:
            log(f"  NVD : HTTP {r.status_code}")
            continue
        reached = True
        for item in r.json().get("vulnerabilities", []):
            parsed = parse_nvd_item(item, cpe, version)
            if parsed:
                results[parsed["cve"]] = parsed
        if not key:
            time.sleep(6)  # limite publique : 5 requêtes / 30 s
    return list(results.values()) if reached else None


def parse_nvd_item(item: dict, cpe_prefix: str, version: str) -> dict | None:
    cve = item.get("cve", {})
    cid = cve.get("id")
    if not cid or cve.get("vulnStatus") == "Rejected":
        return None
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    sev, score = "medium", None
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            data = metrics[key][0].get("cvssData", {})
            score = data.get("baseScore")
            sev = (data.get("baseSeverity") or metrics[key][0].get("baseSeverity") or "MEDIUM").lower()
            break
    if sev not in SEVERITIES:
        sev = "medium"
    v = vulndb.parse_version(version)
    fixes = []
    for conf in cve.get("configurations", []):
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable") or not m.get("criteria", "").startswith(cpe_prefix + ":"):
                    continue
                end = m.get("versionEndExcluding")
                if end and vulndb.parse_version(end) > v:
                    fixes.append(end)
    fixed = min(fixes, key=vulndb.parse_version) if fixes else "voir l'avis"
    return {"cve": cid, "severity": sev, "component": "(voir description)", "description": desc[:400],
            "fixed": fixed, "score": score, "source": "NVD"}


def _max_fix(vulns: list[dict], product: str = "") -> str:
    """Plus petite version qui corrige toutes les CVE listées et n'est elle-même touchée par aucune CVE connue."""
    fixes = [v["fixed"] for v in vulns if re.match(r"\d", v["fixed"])]
    target = max(fixes, key=vulndb.parse_version) if fixes else ""
    for _ in range(5):  # ex. Apache 2.4.64 corrige beaucoup de CVE mais introduit CVE-2025-54090, corrigée en 2.4.65
        again = [v["fixed"] for v in vulndb.lookup(product, target)] if target else []
        if not again:
            break
        target = max(again, key=vulndb.parse_version)
    return target


def run(ctx) -> list[Finding]:
    found, distro = detect(ctx)
    out: list[Finding] = []
    online = not ctx.options.get("offline", False)
    ctx.server_info = list(found.values())
    if not found:
        return [Finding("SRV-UNKNOWN", "Serveur web non identifié", "info", CAT,
                        "Aucun en-tête ni page d'erreur ne révèle le logiciel serveur. C'est une bonne pratique, mais les CVE du serveur n'ont pas pu être vérifiées depuis l'extérieur.",
                        "Vérifiez la version en interne (nginx -v, apachectl -v, php -v, openssl version) et comparez-la aux avis de sécurité de l'éditeur.")]

    summary = []
    for product, item in found.items():
        version = item["version"]
        label = vulndb.PRODUCTS.get(product, {}).get("label", product)
        where = ", ".join(item["where"])
        summary.append(f"{label} {version or '(version masquée)'}  ←  {where}")
        if product not in vulndb.PRODUCTS:
            continue
        info = vulndb.PRODUCTS[product]
        if not version:
            out.append(Finding(f"SRV-{product}-HIDDEN", f"{label} détecté, version masquée", "info", CAT,
                               f"{label} est identifié ({where}) mais sa version n'est pas exposée : bonne pratique, mais les CVE ne peuvent pas être vérifiées depuis l'extérieur.",
                               f"Vérifiez la version en interne et comparez-la à {info['advisories']}"))
            continue

        vulns = vulndb.lookup(product, version)
        if online:
            ctx.log(f"  Recherche NVD pour {label} {version}…")
            remote = nvd_lookup(product, version, ctx.log)
            if remote is not None:
                known = {v["cve"] for v in vulns}
                vulns += [v for v in remote if v["cve"] not in known]
        vulns.sort(key=lambda v: (SEVERITIES.index(v["severity"]), v["cve"]), reverse=False)
        backport = [d for d in distro if d.lower() not in ("win64", "win32", "unix")]
        backport_note = (f"\n\nAttention : la bannière indique un paquet de distribution ({', '.join(backport)}). Les distributions "
                         "rétroportent souvent les correctifs sans changer le numéro de version : vérifiez l'état réel avec "
                         f"« apt changelog {'apache2' if product == 'apache' else product} » ou le suivi CVE de la distribution (ex. ubuntu.com/security/CVE-…).") if backport else ""
        eol = vulndb.is_eol(product, version)
        if vulns:
            worst = vulns[0]["severity"]
            counts = {s: sum(1 for v in vulns if v["severity"] == s) for s in ("critical", "high")}
            target_version = _max_fix(vulns, product)
            details = [{"CVE": v["cve"], "Sévérité": v["severity"], "Composant touché": v["component"],
                        "Description": v["description"], "Corrigé en": v["fixed"]} for v in vulns]
            extra = " dont " + ", ".join(f"{n} {'critique(s)' if s == 'critical' else 'élevée(s)'}" for s, n in counts.items() if n) if any(counts.values()) else ""
            remediation = (f"Mettre à jour {label} vers la version {target_version} au minimum (corrige toutes les CVE listées), "
                           f"idéalement vers la {info['latest']}.\n" + "\n".join("• " + c for c in vulndb.UPDATE_COMMANDS.get(product, []))
                           + f"\nAvis de sécurité officiels : {info['advisories']}")
            out.append(Finding(f"SRV-{product}-CVE", f"{label} {version} vulnérable : {len(vulns)} CVE connue(s){extra}", worst, CAT,
                               f"Version détectée : {label} {version}. Où : {where}. Cette version est concernée par les vulnérabilités ci-dessous ; "
                               "le composant touché indique quel module doit être actif pour que la faille soit exploitable." + backport_note,
                               remediation, url=ctx.target, details=details,
                               references=[info["advisories"]] + [f"https://nvd.nist.gov/vuln/detail/{v['cve']}" for v in vulns[:5]],
                               source="base locale + NVD" if online else "base locale"))
        if eol:
            out.append(Finding(f"SRV-{product}-EOL", f"{label} {version} n'est plus maintenu", "high", CAT,
                               info.get("eol_note", f"Cette branche de {label} ne reçoit plus de correctifs de sécurité.") + f" Où : {where}.",
                               f"Migrer vers {info['latest']}.\n" + "\n".join("• " + c for c in vulndb.UPDATE_COMMANDS.get(product, [])),
                               references=[info["advisories"]]))
        if not vulns and not eol:
            out.append(Finding(f"SRV-{product}-OK", f"{label} {version} : aucune CVE connue", "info", CAT,
                               f"Aucune vulnérabilité connue dans la base locale{' ni dans la NVD' if online else ''} pour cette version. Où : {where}.",
                               f"Continuer à suivre {info['advisories']}"))
    out.append(Finding("SRV-INFO", "Serveur web et composants détectés", "info", CAT,
                       "Logiciels serveur identifiés et emplacement exact de l'information.", evidence="\n".join(summary)))
    return out
