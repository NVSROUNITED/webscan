"""Détection des technologies et versions, puis correspondance avec des vulnérabilités connues.

Deux sources : une petite table locale (seuils de versions connus) et, si le réseau le permet,
la base publique OSV.dev pour les bibliothèques JavaScript.
"""
from __future__ import annotations

import re

import requests

from ..models import Finding

CAT = "Technologies et CVE"

JS_PATTERNS = {
    "jquery": [r"jquery[.-](\d+\.\d+\.\d+)(?:\.min)?\.js", r"/jquery/(\d+\.\d+\.\d+)/", r"jquery\.js\?ver=(\d+\.\d+\.\d+)"],
    "bootstrap": [r"bootstrap[.-](\d+\.\d+\.\d+)", r"/bootstrap/(\d+\.\d+\.\d+)/", r"bootstrap(?:\.min)?\.(?:js|css)\?ver=(\d+\.\d+\.\d+)"],
    "angular": [r"angular[.-](\d+\.\d+\.\d+)(?:\.min)?\.js", r"/angular\.js/(\d+\.\d+\.\d+)/"],
    "lodash": [r"lodash[.-](\d+\.\d+\.\d+)", r"/lodash\.js/(\d+\.\d+\.\d+)/"],
    "moment": [r"moment[.-](\d+\.\d+\.\d+)", r"/moment\.js/(\d+\.\d+\.\d+)/"],
    "vue": [r"vue[.-](\d+\.\d+\.\d+)", r"/vue/(\d+\.\d+\.\d+)/"],
    "jquery-ui": [r"jquery-ui[.-](\d+\.\d+\.\d+)", r"/jqueryui/(\d+\.\d+\.\d+)/"],
}

# Table locale minimaliste (à compléter). (produit, version minimale sûre ou None si fin de vie, sévérité, note, références)
LOCAL_DB = {
    "jquery": [((3, 5, 0), "medium", "jQuery < 3.5.0 : XSS via htmlPrefilter (CVE-2020-11022, CVE-2020-11023).",
                ["https://nvd.nist.gov/vuln/detail/CVE-2020-11022"])],
    "bootstrap": [((3, 4, 1), "medium", "Bootstrap < 3.4.1 / < 4.3.1 : XSS via data-attributes (CVE-2019-8331).",
                   ["https://nvd.nist.gov/vuln/detail/CVE-2019-8331"])],
    "angular": [(None, "medium", "AngularJS 1.x est en fin de vie depuis janvier 2022 et comporte des failles non corrigées.",
                 ["https://docs.angularjs.org/misc/version-support-status"])],
    "lodash": [((4, 17, 21), "medium", "lodash < 4.17.21 : pollution de prototype / injection de commande (CVE-2021-23337).",
                ["https://nvd.nist.gov/vuln/detail/CVE-2021-23337"])],
    "moment": [((2, 29, 4), "low", "moment < 2.29.4 : ReDoS (CVE-2022-31129). La bibliothèque est par ailleurs en maintenance.",
                ["https://nvd.nist.gov/vuln/detail/CVE-2022-31129"])],
    "wordpress": [((6, 5, 0), "medium", "Version de WordPress ancienne : appliquer les mises à jour de sécurité.",
                   ["https://wordpress.org/news/category/security/"])],
}

OSV_ECOSYSTEM = {"jquery": "jquery", "bootstrap": "bootstrap", "angular": "angular", "lodash": "lodash",
                 "moment": "moment", "vue": "vue", "jquery-ui": "jquery-ui"}


def _ver(s: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", s)[:3]) + (0,) * (3 - len(re.findall(r"\d+", s)[:3]))


def detect(ctx) -> list[dict]:
    techs: dict[str, dict] = {}

    def add(name, version, where):
        key = name.lower()
        if key not in techs or (version and not techs[key]["version"]):
            techs[key] = {"name": key, "version": version, "where": where}

    responses = ([ctx.home] if ctx.home is not None else []) + list(ctx.pages.values())
    for r in responses[:15]:
        h = {k.lower(): v for k, v in r.headers.items()}
        server = h.get("server", "")
        for name, pat in (("apache", r"Apache/(\d+\.\d+\.\d+)"), ("nginx", r"nginx/(\d+\.\d+\.\d+)"),
                          ("iis", r"IIS/(\d+\.\d+)"), ("openssl", r"OpenSSL/(\d+\.\d+\.\d+)"),
                          ("php", r"PHP/(\d+\.\d+\.\d+)"), ("litespeed", r"LiteSpeed/?(\d[\d.]*)?")):
            m = re.search(pat, server + " " + h.get("x-powered-by", ""), re.I)
            if m:
                add(name, m.group(1) if m.lastindex else "", "en-tête HTTP")
        for name in ("cloudflare", "nginx", "apache", "litespeed", "caddy", "gunicorn", "uvicorn", "werkzeug", "express"):
            if name in (server + h.get("x-powered-by", "")).lower():
                add(name, "", "en-tête HTTP")
        if "html" not in h.get("content-type", ""):
            continue
        text = r.text[:400000]
        parsed = getattr(r, "webscan_parsed", None)
        gen = parsed.meta.get("generator", "") if parsed else ""
        m = re.search(r"WordPress\s*(\d+\.\d+(?:\.\d+)?)", gen + text[:20000])
        if m:
            add("wordpress", m.group(1), "balise generator")
        elif "/wp-content/" in text:
            add("wordpress", "", "chemins wp-content")
        if gen and "wordpress" not in gen.lower():
            gm = re.match(r"([A-Za-z][\w .-]*?)\s*(\d+(?:\.\d+)+)?$", gen.strip())
            if gm:
                add(gm.group(1).strip(), gm.group(2) or "", "balise generator")
        for lib, pats in JS_PATTERNS.items():
            for p in pats:
                m = re.search(p, text, re.I)
                if m:
                    add(lib, m.group(1), "script chargé par la page")
                    break
        if "jquery" not in techs:
            m = re.search(r"jQuery v(\d+\.\d+\.\d+)", text)
            if m:
                add("jquery", m.group(1), "code inline")
    return list(techs.values())


def _osv(name: str, version: str) -> list[dict] | None:
    """Renvoie la liste des vulnérabilités, ou None si OSV.dev est injoignable."""
    try:
        r = requests.post("https://api.osv.dev/v1/query", timeout=10,
                          json={"package": {"name": OSV_ECOSYSTEM[name], "ecosystem": "npm"}, "version": version})
        return r.json().get("vulns", []) if r.ok else None
    except Exception:
        return None


def run(ctx) -> list[Finding]:
    techs = detect(ctx)
    ctx.technologies = techs
    out: list[Finding] = []
    online = not ctx.options.get("offline", False)
    for t in techs:
        name, version = t["name"], t["version"]
        if name in ("apache", "nginx", "php", "openssl", "iis", "tomcat"):
            continue  # traité en détail par le module « Serveur web et version »
        osv_done = False
        if online and version and name in OSV_ECOSYSTEM:
            vulns = _osv(name, version)
            osv_done = vulns is not None
            if vulns:
                ids = []
                for v in vulns:
                    aliases = [a for a in v.get("aliases", []) if a.startswith("CVE-")]
                    ids.append(aliases[0] if aliases else v.get("id"))
                out.append(Finding(f"CVE-{name}", f"{name} {version} : {len(vulns)} vulnérabilité(s) connue(s)", "medium", CAT,
                                   f"Selon la base OSV.dev, {name} {version} est concerné par : {', '.join(sorted(set(ids))[:15])}.",
                                   f"Mettre à jour {name} vers la dernière version stable.",
                                   evidence=f"Détecté via : {t['where']}",
                                   references=[f"https://osv.dev/list?q={name}&ecosystem=npm"], source="OSV.dev"))
        if osv_done:
            continue
        for safe, sev, note, refs in LOCAL_DB.get(name, []):
            if safe is None or (version and _ver(version) < safe):
                out.append(Finding(f"CVE-{name}", f"{name} {version or ''} obsolète ou vulnérable".strip(), sev, CAT, note,
                                   f"Mettre à jour {name} vers une version maintenue et à jour.",
                                   evidence=f"Version détectée : {version or 'inconnue'} (via {t['where']})", references=refs,
                                   source="table locale"))
    if techs:
        out.append(Finding("TECH-LIST", "Technologies détectées", "info", CAT, "Inventaire des technologies identifiées.",
                           evidence="\n".join(f"{t['name']} {t['version']}  ({t['where']})" for t in techs)))
    return out
