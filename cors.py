from __future__ import annotations

from ..models import Finding

CAT = "CORS"
EVIL = "https://webscan-cors-test.example"


def run(ctx) -> list[Finding]:
    out: list[Finding] = []
    for origin in (EVIL, "null"):
        try:
            r = ctx.client.get(ctx.target, headers={"Origin": origin})
        except Exception:
            continue
        acao = r.headers.get("Access-Control-Allow-Origin", "")
        acac = r.headers.get("Access-Control-Allow-Credentials", "").lower() == "true"
        if acao == origin:
            sev = "high" if acac else "medium"
            out.append(Finding("CORS-REFLECT" if origin != "null" else "CORS-NULL",
                               f"CORS accepte l'origine arbitraire « {origin} »", sev, CAT,
                               "Le serveur renvoie l'origine fournie par le client dans Access-Control-Allow-Origin"
                               + (" avec Allow-Credentials: true : un site tiers peut lire les réponses authentifiées des utilisateurs." if acac else "."),
                               "Utiliser une liste blanche stricte d'origines autorisées ; ne jamais refléter l'en-tête Origin ni autoriser « null ».",
                               evidence=f"Origin: {origin}\nAccess-Control-Allow-Origin: {acao}\nAccess-Control-Allow-Credentials: {acac}",
                               url=r.url, references=["https://portswigger.net/web-security/cors"]))
            break
        if acao == "*" and origin == EVIL:
            out.append(Finding("CORS-WILDCARD", "CORS ouvert à toutes les origines (*)", "low", CAT,
                               "Toute origine peut lire les réponses non authentifiées. Acceptable pour des ressources publiques uniquement.",
                               "Restreindre Access-Control-Allow-Origin aux domaines de confiance si le contenu n'est pas public.",
                               evidence=f"Access-Control-Allow-Origin: {acao}", url=r.url))
            break
    return out
