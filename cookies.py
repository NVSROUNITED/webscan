from __future__ import annotations

from ..models import Finding

CAT = "Cookies"
SESSION_HINTS = ("sess", "sid", "auth", "token", "jwt", "login", "remember")


def _set_cookies(resp) -> list[str]:
    raw = getattr(resp.raw, "headers", None)
    if raw is not None and hasattr(raw, "getlist"):
        return raw.getlist("Set-Cookie")
    v = resp.headers.get("Set-Cookie")
    return [v] if v else []


def run(ctx) -> list[Finding]:
    out: list[Finding] = []
    seen: set[str] = set()
    responses = [ctx.home] + list(ctx.pages.values()) if ctx.home is not None else list(ctx.pages.values())
    for resp in responses:
        for hist in list(getattr(resp, "history", [])) + [resp]:
            for header in _set_cookies(hist):
                name = header.split("=", 1)[0].strip()
                if name in seen:
                    continue
                seen.add(name)
                attrs = [a.strip().lower() for a in header.split(";")[1:]]
                flags = {a.split("=")[0] for a in attrs}
                sensitive = any(s in name.lower() for s in SESSION_HINTS)
                missing = []
                if "secure" not in flags and ctx.is_https:
                    missing.append("Secure")
                if "httponly" not in flags:
                    missing.append("HttpOnly")
                if "samesite" not in flags:
                    missing.append("SameSite")
                samesite_none = any(a.startswith("samesite=none") for a in attrs)
                if samesite_none and "secure" not in flags:
                    missing.append("Secure (obligatoire avec SameSite=None)")
                if missing:
                    sev = "medium" if sensitive and ("Secure" in missing or "HttpOnly" in missing) else "low"
                    out.append(Finding(f"COOKIE-FLAGS-{name[:30]}", f"Cookie « {name} » sans attributs de sécurité", sev, CAT,
                                       f"Attributs manquants : {', '.join(missing)}. "
                                       + ("Ce cookie semble lié à la session/authentification." if sensitive else ""),
                                       "Définir les cookies avec Secure; HttpOnly; SameSite=Lax (ou Strict).",
                                       evidence=header.split(";")[0][:40] + "...; " + "; ".join(attrs), url=hist.url,
                                       references=["https://owasp.org/www-community/controls/SecureCookieAttribute"]))
    return out
