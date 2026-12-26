"""Authentification et session : inspection des jetons JWT et analyse des formulaires de connexion.

Passif : on décode les JWT trouvés dans les cookies et le contenu déjà récupéré (le décodage base64
d'un JWT ne vérifie pas la signature et ne contacte personne). Aucune tentative de connexion, aucun
test de force brute : les faiblesses de politique sont signalées pour revue manuelle.
"""
from __future__ import annotations

import base64
import binascii
import json
import re

from ..models import Finding

CAT = "Authentification / session"

JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]{6,}\.eyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]*")


def _b64url(seg: str) -> bytes:
    seg += "=" * (-len(seg) % 4)
    return base64.urlsafe_b64decode(seg)


def _set_cookies(resp) -> list[str]:
    raw = getattr(resp.raw, "headers", None)
    if raw is not None and hasattr(raw, "getlist"):
        return raw.getlist("Set-Cookie")
    v = resp.headers.get("Set-Cookie")
    return [v] if v else []


def _decode(jwt: str):
    try:
        h, p, _ = jwt.split(".")
        header = json.loads(_b64url(h))
        payload = json.loads(_b64url(p))
        return header, payload
    except (ValueError, binascii.Error, json.JSONDecodeError, UnicodeDecodeError):
        return None, None


def run(ctx) -> list[Finding]:
    out: list[Finding] = []
    responses = ([ctx.home] if ctx.home is not None else []) + list(ctx.pages.values())

    # 1) Jetons JWT (cookies + corps des réponses).
    seen_jwt: set[str] = set()
    for resp in responses:
        blobs = [resp.text] if resp.headers.get("Content-Type", "").split(";")[0] in (
            "text/html", "application/json", "application/javascript", "text/javascript") else []
        blobs += _set_cookies(resp)
        for blob in blobs:
            for jwt in JWT_RE.findall(blob):
                sig = jwt.rsplit(".", 1)[0]
                if sig in seen_jwt:
                    continue
                seen_jwt.add(sig)
                header, payload = _decode(jwt)
                if header is None:
                    continue
                alg = str(header.get("alg", "")).lower()
                where = resp.url
                if alg in ("none", ""):
                    out.append(Finding("AUTH-JWT-NONE", "JWT avec algorithme « none » détecté", "critical", CAT,
                                       "Un jeton JWT utilise l'algorithme « none » (aucune signature). Si le serveur l'accepte, "
                                       "un attaquant forge n'importe quel jeton (par ex. en se déclarant administrateur) et "
                                       "prend le contrôle de n'importe quel compte.",
                                       "Refuser explicitement alg=none côté serveur, fixer l'algorithme attendu à la vérification "
                                       "(ne jamais faire confiance à l'en-tête alg), et utiliser une clé forte.",
                                       evidence=f"Trouvé dans {where}\nen-tête JWT : {json.dumps(header)[:120]}",
                                       references=["https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html"]))
                elif "exp" not in (payload or {}):
                    out.append(Finding("AUTH-JWT-NOEXP", "JWT sans date d'expiration", "low", CAT,
                                       f"Un jeton JWT (alg {alg or '?'}) ne contient pas de champ « exp ». Un jeton volé reste "
                                       "alors valable indéfiniment : l'attaquant garde l'accès même après un changement de mot de passe.",
                                       "Ajouter une expiration courte (exp) et un mécanisme de révocation (liste de jetons "
                                       "révoqués ou rotation des clés).",
                                       evidence=f"Trouvé dans {where}\ncharge JWT : {json.dumps(payload)[:160]}"))
                else:
                    out.append(Finding("AUTH-JWT-INFO", "Jeton JWT exposé côté client", "info", CAT,
                                       f"Un JWT (alg {alg}) est présent côté client. Vérifiez qu'il est transmis de façon sûre "
                                       "(cookie HttpOnly+Secure plutôt que localStorage) et que la signature est bien contrôlée côté serveur.",
                                       "Préférer un cookie HttpOnly/Secure/SameSite au stockage dans localStorage (lisible par toute XSS).",
                                       evidence=f"Trouvé dans {where}, alg={alg}, champs={', '.join((payload or {}).keys())}"))

    # 2) Formulaire de connexion détecté (conseils de durcissement, non testé activement).
    login_pages = []
    for form in ctx.forms:
        if any(i.get("type") == "password" for i in form["inputs"]):
            login_pages.append(form.get("page", ""))
    if login_pages:
        out.append(Finding("AUTH-LOGIN", "Formulaire de connexion détecté", "info", CAT,
                           "Une page de connexion est présente. WebScan ne teste pas les identifiants ni la résistance au "
                           "bourrage/force brute (actions intrusives). Vérifiez manuellement les protections ci-dessous.",
                           "Mettre en place : limitation du nombre de tentatives et temporisation, double authentification (MFA), "
                           "verrouillage/alerte après échecs répétés, politique de mot de passe robuste, et pas de message "
                           "distinguant « identifiant inconnu » de « mot de passe incorrect » (évite l'énumération de comptes).",
                           evidence="\n".join(dict.fromkeys(login_pages))[:1000],
                           references=["https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html"]))
    return out
