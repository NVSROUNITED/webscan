"""CSRF : formulaires qui changent d'état sans jeton anti-CSRF et cookies de session sans SameSite.

Analyse uniquement (lecture des formulaires et des en-têtes Set-Cookie).
Aucun formulaire n'est soumis : rien n'est modifié sur la cible.
"""
from __future__ import annotations

from ..models import Finding

CAT = "CSRF"

# Noms de champ qui ressemblent à un jeton anti-CSRF.
TOKEN_HINTS = ("csrf", "xsrf", "authenticity_token", "_token", "token", "nonce", "verification",
               "__requestverificationtoken", "anti-forgery", "antiforgery", "form_key", "csrfmiddlewaretoken")
# Formulaires de recherche / filtres : un POST sans jeton y est peu grave (pas d'effet de bord).
SEARCHY = ("search", "recherche", "query", "q", "filter", "filtre", "lang", "locale")
SESSION_HINTS = ("sess", "sid", "auth", "token", "jwt", "login", "remember")


def _set_cookies(resp) -> list[str]:
    raw = getattr(resp.raw, "headers", None)
    if raw is not None and hasattr(raw, "getlist"):
        return raw.getlist("Set-Cookie")
    v = resp.headers.get("Set-Cookie")
    return [v] if v else []


def _form_has_token(form) -> bool:
    for i in form["inputs"]:
        name = (i.get("name") or "").lower()
        if any(h in name for h in TOKEN_HINTS):
            return True
        # Certains frameworks placent le jeton dans un champ hidden à valeur longue aléatoire.
        if i.get("type") == "hidden" and len(i.get("value") or "") >= 20 and any(
                c.isdigit() for c in (i.get("value") or "")) and any(c.isalpha() for c in (i.get("value") or "")):
            return True
    return False


def _is_searchy(form) -> bool:
    if form["action_url"] and any(s in form["action_url"].lower() for s in SEARCHY):
        return True
    names = [(i.get("name") or "").lower() for i in form["inputs"]]
    meaningful = [n for n in names if n and not any(h in n for h in TOKEN_HINTS)]
    return bool(meaningful) and all(any(s in n for s in SEARCHY) for n in meaningful)


def run(ctx) -> list[Finding]:
    out: list[Finding] = []

    # 1) SameSite des cookies de session (facteur aggravant pour la CSRF).
    session_without_samesite: list[str] = []
    seen_cookie: set[str] = set()
    responses = ([ctx.home] if ctx.home is not None else []) + list(ctx.pages.values())
    for resp in responses:
        for hist in list(getattr(resp, "history", [])) + [resp]:
            for header in _set_cookies(hist):
                name = header.split("=", 1)[0].strip()
                if name in seen_cookie:
                    continue
                seen_cookie.add(name)
                attrs = [a.strip().lower() for a in header.split(";")[1:]]
                flags = {a.split("=")[0] for a in attrs}
                if any(s in name.lower() for s in SESSION_HINTS) and "samesite" not in flags:
                    session_without_samesite.append(name)

    # 2) Formulaires POST sans jeton anti-CSRF.
    vulnerable: list[str] = []
    for form in ctx.forms:
        if form.get("method") != "post":
            continue
        if _is_searchy(form):
            continue
        if _form_has_token(form):
            continue
        vulnerable.append(f"{form.get('page', '')} → {form.get('action_url', '')} "
                          f"(champs : {', '.join(i.get('name', '') for i in form['inputs'] if i.get('name')) or '—'})")

    if vulnerable:
        aggravating = ""
        if session_without_samesite:
            aggravating = (f" De plus, le(s) cookie(s) de session {', '.join(session_without_samesite[:5])} "
                           "n'ont pas d'attribut SameSite, ce qui lève la dernière barrière du navigateur contre la CSRF.")
        sev = "high" if session_without_samesite else "medium"
        out.append(Finding("CSRF-NOTOKEN", "Formulaire POST sans jeton anti-CSRF", sev, CAT,
                           "Un ou plusieurs formulaires modifient l'état du serveur (POST) sans champ de jeton anti-CSRF "
                           "détectable." + aggravating + " (Détection heuristique : un jeton transmis par en-tête HTTP "
                           "personnalisé ou un schéma double-submit cookie n'est pas visible côté client.)",
                           "Ajouter un jeton anti-CSRF unique par session/formulaire et le vérifier côté serveur à chaque POST.",
                           evidence="\n".join(vulnerable[:15]),
                           references=["https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html"]))
    elif session_without_samesite:
        out.append(Finding("CSRF-SAMESITE", "Cookie de session sans attribut SameSite", "low", CAT,
                           f"Le(s) cookie(s) {', '.join(session_without_samesite[:5])} n'ont pas d'attribut SameSite. "
                           "Sans lui, un site tiers peut déclencher des requêtes authentifiées (CSRF) si un formulaire "
                           "n'est pas protégé par ailleurs.",
                           "Ajouter SameSite=Lax (ou Strict) aux cookies de session.",
                           evidence=", ".join(session_without_samesite),
                           references=["https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html"]))

    out.append(Finding("CSRF-SUMMARY", "Couverture du test CSRF", "info", CAT,
                       f"{sum(1 for f in ctx.forms if f.get('method') == 'post')} formulaire(s) POST analysé(s). "
                       "Les formulaires de recherche/filtre sont ignorés (sans effet de bord). La vérification réelle "
                       "d'une protection CSRF nécessite un test authentifié manuel."))
    return out
