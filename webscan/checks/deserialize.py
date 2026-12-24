"""Désérialisation d'objets et secrets exposés.

Analyse PASSIVE du contenu déjà récupéré (pages, champs cachés, cookies) + des scripts JavaScript
du même hôte. Aucune charge n'est envoyée : on cherche des marqueurs d'objets sérialisés et des
secrets (clés d'API, JWT, clés privées) laissés dans le code ou les champs.
"""
from __future__ import annotations

import re
from urllib.parse import urljoin, urlparse

from ..models import Finding

CAT = "Désérialisation / secrets"

# Marqueurs d'objets sérialisés.
JAVA_B64 = re.compile(r"rO0AB[A-Za-z0-9+/=]{8,}")          # flux Java sérialisé en base64 (\xac\xed\x00\x05)
PHP_SER = re.compile(r'(?:^|[=&"\'])O:\d+:"[^"]+":\d+:\{')  # objet PHP sérialisé

# Secrets (motifs à faible taux de faux positifs).
SECRET_PATTERNS = [
    ("Clé d'accès AWS", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Clé d'API Google", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Jeton Slack", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,48}\b")),
    ("Clé secrète Stripe", re.compile(r"\bsk_live_[0-9A-Za-z]{24,}\b")),
    ("Jeton GitHub", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{36,}\b")),
    ("Clé privée", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    ("Jeton JWT", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")),
    ("Webhook Slack", re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,}")),
    ("Clé privée Firebase/GCP", re.compile(r'"private_key"\s*:\s*"-----BEGIN')),
]
# Contextes où un secret est vraiment préoccupant (évite de signaler un JWT public d'exemple).
SECRET_KEY_HINTS = re.compile(r"(api[_-]?key|secret|token|password|passwd|aws|private[_-]?key|client[_-]?secret)", re.I)


def _set_cookies(resp) -> list[str]:
    raw = getattr(resp.raw, "headers", None)
    if raw is not None and hasattr(raw, "getlist"):
        return raw.getlist("Set-Cookie")
    v = resp.headers.get("Set-Cookie")
    return [v] if v else []


def run(ctx) -> list[Finding]:
    out: list[Finding] = []
    responses = ([ctx.home] if ctx.home is not None else []) + list(ctx.pages.values())

    viewstate_pages, java_hits, php_hits = [], [], []
    for resp in responses:
        parsed = getattr(resp, "webscan_parsed", None)
        text = resp.text if "html" in resp.headers.get("Content-Type", "") else ""
        # .NET ViewState (hidden __VIEWSTATE).
        if parsed:
            for form in [f for f in ctx.forms if f.get("page") == resp.url]:
                for i in form["inputs"]:
                    if (i.get("name") or "").upper() == "__VIEWSTATE" and i.get("value"):
                        viewstate_pages.append(resp.url)
        if "__VIEWSTATE" in text and resp.url not in viewstate_pages:
            viewstate_pages.append(resp.url)
        # Flux sérialisés dans le corps, les champs cachés et les cookies.
        blob = text
        for header in _set_cookies(resp):
            blob += "\n" + header
        if JAVA_B64.search(blob):
            java_hits.append(resp.url)
        if PHP_SER.search(blob):
            php_hits.append(resp.url)

    if viewstate_pages:
        out.append(Finding("DESER-VIEWSTATE", "ASP.NET ViewState présent", "low", CAT,
                           "Des pages utilisent __VIEWSTATE (objet .NET sérialisé). Si la protection d'intégrité (MAC) "
                           "est désactivée ou si la clé machine (machineKey) a fuité, un attaquant peut forger un "
                           "ViewState malveillant et obtenir l'exécution de code à distance (ex. CVE ViewState).",
                           "Vérifier que enableViewStateMac=true et viewStateEncryptionMode=Always, garder la machineKey "
                           "secrète et à jour, et migrer vers une version .NET maintenue.",
                           evidence="\n".join(viewstate_pages[:10]),
                           references=["https://owasp.org/www-community/vulnerabilities/Deserialization_of_untrusted_data"]))
    if java_hits:
        out.append(Finding("DESER-JAVA", "Objet Java sérialisé exposé", "high", CAT,
                           "Un flux Java sérialisé (préfixe « rO0AB ») apparaît dans une réponse, un champ caché ou un "
                           "cookie. S'il est renvoyé puis désérialisé côté serveur sans contrôle, un attaquant peut forger "
                           "un objet malveillant menant à l'exécution de code à distance (chaînes de gadgets type ysoserial).",
                           "Ne jamais désérialiser de données venant du client ; utiliser un format de données (JSON) sans "
                           "reconstruction d'objets, signer/chiffrer les états côté serveur, et mettre en place une liste "
                           "blanche de classes (ObjectInputFilter).",
                           evidence="\n".join(java_hits[:10]),
                           references=["https://owasp.org/www-community/vulnerabilities/Deserialization_of_untrusted_data"]))
    if php_hits:
        out.append(Finding("DESER-PHP", "Objet PHP sérialisé exposé", "high", CAT,
                           "Un objet PHP sérialisé (motif « O:n:\"…\" ») apparaît dans une réponse, un champ caché ou un "
                           "cookie. Passé à unserialize() sans contrôle, il permet l'injection d'objets PHP (POP chains) et "
                           "souvent l'exécution de code.",
                           "Ne pas utiliser unserialize() sur des données utilisateur ; préférer json_decode(), ou passer "
                           "allowed_classes=false, et signer les données d'état.",
                           evidence="\n".join(php_hits[:10]),
                           references=["https://owasp.org/www-community/vulnerabilities/PHP_Object_Injection"]))

    # Secrets dans le HTML et le JavaScript du même hôte.
    scanned_js: set[str] = set()
    secret_hits: list[str] = []
    seen_secrets: set[str] = set()

    def scan_text(where: str, text: str) -> None:
        for label, pat in SECRET_PATTERNS:
            for m in pat.finditer(text):
                val = m.group(0)
                # Pour les JWT, n'alerter que si le contexte évoque un secret (évite les jetons d'exemple).
                if label == "Jeton JWT":
                    ctx_around = text[max(0, m.start() - 40): m.start()]
                    if not SECRET_KEY_HINTS.search(ctx_around):
                        continue
                key = (label, val[:16])
                if key in seen_secrets:
                    continue
                seen_secrets.add(key)
                redacted = val[:10] + "…" + val[-4:] if len(val) > 18 else val[:6] + "…"
                secret_hits.append(f"{label} dans {where} : {redacted}")

    for resp in responses:
        if "html" in resp.headers.get("Content-Type", "") or "javascript" in resp.headers.get("Content-Type", ""):
            scan_text(resp.url, resp.text)
        parsed = getattr(resp, "webscan_parsed", None)
        if not parsed:
            continue
        for src in parsed.scripts:
            full = urljoin(resp.url, src)
            if not full.endswith(".js") or full in scanned_js or not ctx.client.in_scope(full):
                continue
            scanned_js.add(full)
            if len(scanned_js) > 25:
                break
            try:
                js = ctx.client.get(full)
            except Exception:
                continue
            scan_text(full, js.text)

    if secret_hits:
        out.append(Finding("SECRET-EXPOSED", "Secret exposé dans le code côté client", "critical", CAT,
                           "Des identifiants/clés secrets apparaissent dans le HTML ou le JavaScript servi au navigateur. "
                           "Tout visiteur (et tout robot) peut les lire et s'en servir directement : accès aux services "
                           "tiers, à la base de données ou usurpation côté serveur.",
                           "Retirer ces secrets du code client, les considérer comme COMPROMIS et les révoquer/changer "
                           "immédiatement. Garder les clés côté serveur ; pour le front, n'exposer que des clés publiques "
                           "restreintes par domaine.",
                           evidence="\n".join(secret_hits[:20]),
                           references=["https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html"]))
    return out
