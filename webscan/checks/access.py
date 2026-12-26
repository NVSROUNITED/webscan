"""Contrôle d'accès / IDOR (références directes d'objet non sécurisées).

Repère les identifiants numériques/séquentiels dans les URL : ce sont les cibles typiques d'IDOR
(accéder à l'objet d'un autre utilisateur en changeant un numéro). Par défaut, simple signalement
pour revue manuelle (aucune énumération). En mode agressif, un objet voisin est demandé pour voir
s'il est accessible (GET en lecture seule, quelques cas seulement).
"""
from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlparse

from ..models import Finding
from .injection import _with_param

CAT = "Contrôle d'accès (IDOR)"

ID_NAME = re.compile(r"(^|_)(id|uid|pid|gid|no|num|ref|key|order|invoice|account|user|customer|member|"
                     r"doc|file|item|record|product|post|msg|message|ticket|cart)s?$", re.I)
NUM_PATH = re.compile(r"/(\d{1,10})(?=/|$)")
LOGIN_MARK = re.compile(r"(se connecter|connexion|login|sign in|mot de passe|password|unauthor|forbidden|403)", re.I)


def _candidates(ctx):
    """(url, param|None, valeur_entière) : paramètres numériques à nom d'id + segments de chemin numériques."""
    out, seen = [], set()
    for url in list(dict.fromkeys(ctx.visited + list(ctx.pages))):
        p = urlparse(url)
        for k, v in parse_qsl(p.query, keep_blank_values=True):
            if v.isdigit() and (ID_NAME.search(k) or len(v) <= 6):
                key = (p.path, k)
                if key not in seen:
                    seen.add(key)
                    out.append((url, k, int(v)))
        for m in NUM_PATH.finditer(p.path):
            key = (p.path[:m.start()], "<path>")
            if key not in seen:
                seen.add(key)
                out.append((url, None, int(m.group(1))))
    return out


def run(ctx) -> list[Finding]:
    out: list[Finding] = []
    cand = _candidates(ctx)
    if not cand:
        return out

    listing = []
    for url, param, val in cand[:40]:
        p = urlparse(url)
        listing.append(f"{p.path}{'?' + param + '=' + str(val) if param else ' (id ' + str(val) + ' dans le chemin)'}")

    # Sonde agressive optionnelle : demander un objet voisin (lecture seule).
    confirmed = []
    if ctx.options.get("aggressive"):
        for url, param, val in cand[:6]:
            if param is None:
                continue  # on ne réécrit pas les identifiants de chemin automatiquement
            try:
                base = ctx.client.get(url)
                neighbor = ctx.client.get(_with_param(url, param, str(val + 1)), allow_redirects=False)
            except Exception:
                continue
            if (neighbor.status_code == 200 and base.status_code == 200
                    and neighbor.text != base.text
                    and not LOGIN_MARK.search(neighbor.text[:3000])
                    and 0.5 <= (len(neighbor.text) / max(1, len(base.text))) <= 2.0):
                confirmed.append(f"{urlparse(url).path}?{param}={val} → {param}={val + 1} (HTTP 200, contenu différent)")

    if confirmed:
        out.append(Finding("ACCESS-IDOR-OBJ", "Objets voisins accessibles par changement d'identifiant", "medium", CAT,
                           "En remplaçant un identifiant numérique par un identifiant voisin, le serveur renvoie un autre "
                           "objet sans refus. Si ces objets devraient être privés, c'est une IDOR : un attaquant lit (ou "
                           "modifie) les données d'autres utilisateurs en incrémentant un numéro. À confirmer selon que "
                           "l'accès doit être authentifié ou réservé.",
                           "Vérifier à chaque accès que l'objet appartient bien à l'utilisateur connecté (contrôle d'accès "
                           "côté serveur), et préférer des identifiants non devinables (UUID) aux numéros séquentiels.",
                           evidence="\n".join(confirmed[:15]),
                           references=["https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html"]))
    else:
        out.append(Finding("ACCESS-IDOR", "Identifiants numériques exposés (IDOR à vérifier)", "low", CAT,
                           "Des identifiants numériques/séquentiels apparaissent dans les URL. Ce sont les cibles classiques "
                           "d'IDOR : si le serveur ne vérifie pas que l'objet appartient à l'utilisateur, changer le numéro "
                           "donne accès aux données d'autrui. WebScan n'énumère pas automatiquement (par prudence) : à tester "
                           "manuellement avec deux comptes, ou relancer en mode --aggressive.",
                           "Contrôler la propriété de l'objet côté serveur à chaque requête et utiliser des identifiants non "
                           "devinables (UUID).",
                           evidence="\n".join(listing[:30]),
                           references=["https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html"]))
    return out
