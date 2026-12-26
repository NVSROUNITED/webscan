"""Audit hors ligne des empreintes (hachages) de mots de passe exposés — équivalent intégré et borné de hashcat.

Collecte les empreintes de mots de passe qui traînent dans le contenu servi (fichiers .htpasswd exposés,
HTML/JS, sauvegardes), identifie leur type, puis teste UNIQUEMENT une courte liste intégrée de mots de
passe très courants pour repérer les plus faibles. 100 % HORS LIGNE et borné : aucune connexion réseau
au-delà de la récupération déjà autorisée, aucune force brute massive, aucun dictionnaire externe.

À n'utiliser que sur des empreintes issues de vos propres systèmes ou d'une cible autorisée : l'objectif
est de démontrer au propriétaire qu'un hachage exposé + un mot de passe faible = compromission immédiate.

Les types salés modernes (bcrypt, sha512crypt…) ne sont testés que si « bcrypt » ou « passlib » sont
installés ; sinon ils sont seulement identifiés et signalés comme exposés.
"""
from __future__ import annotations

import base64
import hashlib
import re

from ..models import Finding

CAT = "Empreintes de mots de passe"

# Petite liste intégrée de mots de passe très courants (démonstration, pas une attaque par dictionnaire complète).
COMMON = [
    "123456", "password", "123456789", "12345678", "12345", "1234567", "qwerty", "abc123", "111111",
    "123123", "admin", "letmein", "welcome", "monkey", "dragon", "master", "login", "passw0rd",
    "password1", "root", "toor", "test", "guest", "changeme", "secret", "hunter2", "azerty",
    "motdepasse", "soleil", "iloveyou", "sunshine", "princess", "football", "000000", "qwerty123",
    "admin123", "root123", "pass", "pass123", "P@ssw0rd", "Password1", "Welcome1", "adminadmin",
    "superman", "batman", "trustno1", "whatever", "zaq12wsx", "qazwsx", "123qwe", "1q2w3e4r",
]

CREDENTIAL_FILES = ["/.htpasswd", "/.htpasswd.bak", "/htpasswd", "/users.txt", "/passwd", "/shadow"]
HINT = re.compile(r"(pass|pwd|hash|secret|login|user|cred|htpasswd|md5|sha)", re.I)


def _digest(algo, pw: str) -> str:
    return hashlib.new(algo, pw.encode()).hexdigest()


def _check_apache_sha(value: str, pw: str) -> bool:
    try:
        return base64.b64encode(hashlib.sha1(pw.encode()).digest()).decode() == value
    except Exception:
        return False


def _check_apache_ssha(value: str, pw: str) -> bool:
    try:
        raw = base64.b64decode(value)
        digest, salt = raw[:20], raw[20:]
        return hashlib.sha1(pw.encode() + salt).digest() == digest
    except Exception:
        return False


def _check_crypt(h: str, pw: str) -> bool | None:
    """True/False si on sait tester ce hachage salé, None si aucune bibliothèque disponible."""
    if h.startswith(("$2a$", "$2b$", "$2y$")):
        try:
            import bcrypt
            return bcrypt.checkpw(pw.encode(), h.encode())
        except Exception:
            try:
                from passlib.hash import bcrypt as pl_bcrypt
                return pl_bcrypt.verify(pw, h)
            except Exception:
                return None
    scheme = {"$1$": "md5_crypt", "$5$": "sha256_crypt", "$6$": "sha512_crypt", "$apr1$": "apr_md5_crypt"}
    for prefix, name in scheme.items():
        if h.startswith(prefix):
            try:
                import importlib
                mod = importlib.import_module("passlib.hash")
                return getattr(mod, name).verify(pw, h)
            except Exception:
                return None
    return None


def _identify(value: str) -> tuple[str, str] | None:
    """(type lisible, forme normalisée) ou None si ce n'est pas une empreinte reconnue."""
    v = value.strip()
    if v.startswith("$apr1$"):
        return "Apache MD5 (apr1)", v
    if v.startswith(("$2a$", "$2b$", "$2y$")):
        return "bcrypt", v
    if v.startswith("$6$"):
        return "sha512crypt", v
    if v.startswith("$5$"):
        return "sha256crypt", v
    if v.startswith("$1$"):
        return "md5crypt", v
    if v.startswith("{SHA}"):
        return "Apache {SHA} (SHA-1)", v
    if v.startswith("{SSHA}"):
        return "Apache {SSHA} (SHA-1 salé)", v
    if re.fullmatch(r"[0-9a-fA-F]{32}", v):
        return "MD5 brut", v.lower()
    if re.fullmatch(r"[0-9a-fA-F]{40}", v):
        return "SHA-1 brut", v.lower()
    if re.fullmatch(r"[0-9a-fA-F]{64}", v):
        return "SHA-256 brut", v.lower()
    return None


def _crack(kind: str, value: str) -> str | None:
    """Renvoie le mot de passe faible trouvé dans la liste intégrée, ou None. Retourne \"?\" si non testable."""
    for pw in COMMON:
        try:
            if kind == "MD5 brut" and _digest("md5", pw) == value:
                return pw
            if kind == "SHA-1 brut" and _digest("sha1", pw) == value:
                return pw
            if kind == "SHA-256 brut" and _digest("sha256", pw) == value:
                return pw
            if kind.startswith("Apache {SHA}") and _check_apache_sha(value[5:], pw):
                return pw
            if kind.startswith("Apache {SSHA}") and _check_apache_ssha(value[6:], pw):
                return pw
            if kind in ("bcrypt", "sha512crypt", "sha256crypt", "md5crypt", "Apache MD5 (apr1)"):
                res = _check_crypt(value, pw)
                if res is None:
                    return "?"
                if res:
                    return pw
        except Exception:
            continue
    return None


def _extract(text: str, where: str) -> list[dict]:
    hits: list[dict] = []
    for line in text.splitlines():
        line = line.strip()
        # Format htpasswd / passwd : utilisateur:empreinte
        m = re.match(r"^([\w.@+-]{1,64}):([^\s:]{6,200})$", line)
        if m:
            kind = _identify(m.group(2))
            if kind:
                hits.append({"utilisateur": m.group(1), "type": kind[0], "value": kind[1], "where": where})
            elif HINT.search(line) and re.fullmatch(r"[\x20-\x7e]{1,40}", m.group(2)):
                # entrée htpasswd en clair (rare mais grave)
                hits.append({"utilisateur": m.group(1), "type": "mot de passe en clair", "value": m.group(2), "where": where})
            continue
    # Empreintes crypt isolées dans le contenu, avec un indice de contexte proche.
    for m in re.finditer(r"\$(?:apr1|1|5|6|2[aby])\$[./A-Za-z0-9$]{10,}", text):
        around = text[max(0, m.start() - 40):m.start()]
        if HINT.search(around):
            kind = _identify(m.group(0))
            if kind:
                hits.append({"utilisateur": "?", "type": kind[0], "value": kind[1], "where": where})
    return hits


def run(ctx) -> list[Finding]:
    out: list[Finding] = []
    seen_values: set[str] = set()
    hits: list[dict] = []

    # 1) Contenu déjà récupéré (page d'accueil + pages explorées).
    responses = ([ctx.home] if ctx.home is not None else []) + list(ctx.pages.values())
    for resp in responses:
        try:
            ctype = resp.headers.get("Content-Type", "")
            if "html" in ctype or "javascript" in ctype or "text/plain" in ctype:
                for h in _extract(resp.text, resp.url):
                    if h["value"] not in seen_values:
                        seen_values.add(h["value"])
                        hits.append(h)
        except Exception:
            continue

    # 2) Fichiers d'identifiants courants (GET seul, dans le périmètre).
    base = f"{ctx.parsed.scheme}://{ctx.parsed.netloc}"
    for path in CREDENTIAL_FILES:
        try:
            r = ctx.client.get(base + path, allow_redirects=False)
        except Exception:
            continue
        if r.status_code == 200 and "html" not in r.headers.get("Content-Type", "").lower():
            for h in _extract(r.text, base + path):
                if h["value"] not in seen_values:
                    seen_values.add(h["value"])
                    hits.append(h)

    if not hits:
        return out

    # 3) Audit hors ligne contre la liste intégrée.
    weak, untested = [], []
    rows = []
    for h in hits:
        cracked = h["value"] if h["type"] == "mot de passe en clair" else _crack(h["type"], h["value"])
        if cracked == "?":
            untested.append(h["type"])
            status = "non testé (installez passlib/bcrypt)"
        elif cracked:
            masked = cracked[:2] + "•" * max(1, len(cracked) - 2)
            weak.append(h)
            status = f"MOT DE PASSE FAIBLE : {masked}"
        else:
            status = "résiste à la liste courante"
        rows.append({"Utilisateur": h["utilisateur"], "Type": h["type"], "Source": h["where"], "Résultat": status})

    # Exposition des empreintes : un fait grave en soi.
    out.append(Finding("HASH-EXPOSED", f"{len(hits)} empreinte(s) de mot de passe exposée(s)", "high", CAT,
                       f"{len(hits)} empreinte(s) de mot de passe ont été trouvées dans le contenu servi (fichier .htpasswd, "
                       "code, sauvegarde). Une empreinte exposée peut être cassée hors ligne, sans aucune limite de tentatives, "
                       "jusqu'à retrouver le mot de passe d'origine.",
                       "Retirer immédiatement ces empreintes de tout contenu accessible publiquement, puis faire changer les "
                       "mots de passe concernés : considérez-les comme compromis.",
                       details=rows[:40], location="Empreintes exposées sur " + base,
                       evidence="\n".join(f"{r['Utilisateur']} · {r['Type']} · {r['Résultat']}" for r in rows[:40])))

    if weak:
        names = ", ".join(sorted({w["utilisateur"] for w in weak if w["utilisateur"] != "?"})) or "compte(s) concerné(s)"
        out.append(Finding("HASH-WEAK", f"{len(weak)} mot(s) de passe faible(s) retrouvé(s) hors ligne", "critical", CAT,
                           f"L'audit hors ligne a retrouvé le mot de passe de {len(weak)} compte(s) ({names}) en testant une "
                           "simple liste de mots de passe très courants. Un attaquant disposant de ces empreintes se connecte "
                           "directement avec les identifiants d'origine.",
                           "Réinitialiser ces mots de passe sans délai, imposer une politique de mots de passe robustes et la "
                           "double authentification, et utiliser un algorithme de hachage lent et salé (bcrypt, argon2) côté serveur.",
                           location="Comptes : " + names,
                           evidence="\n".join(f"{w['utilisateur']} ({w['type']})" for w in weak[:40])))

    if untested:
        out.append(Finding("HASH-UNTESTED", "Empreintes salées non testées (bibliothèque absente)", "info", CAT,
                           "Des empreintes salées (bcrypt / sha*crypt / apr1) ont été identifiées mais n'ont pas pu être testées "
                           "faute de bibliothèque. Elles restent exposées et cassables hors ligne par un attaquant équipé.",
                           "Installer « passlib » et « bcrypt » pour l'audit (pip install passlib bcrypt), et surtout retirer ces "
                           "empreintes du contenu public.",
                           evidence="Types : " + ", ".join(sorted(set(untested)))))
    return out
