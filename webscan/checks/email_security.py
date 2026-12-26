"""Protection du domaine contre l'usurpation d'e-mail (SPF, DMARC, CAA). Requêtes DNS uniquement."""
from __future__ import annotations

import ipaddress

import dns.exception
import dns.resolver

from ..models import Finding

CAT = "E-mail et DNS du domaine"


def lookup(name: str, rtype: str) -> list[str] | None:
    """Liste des enregistrements ; [] si absent ; None si la résolution a échoué (on ne conclut rien)."""
    try:
        answer = dns.resolver.resolve(name, rtype, lifetime=6)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except dns.exception.DNSException:
        return None
    if rtype == "TXT":
        return [b"".join(r.strings).decode("utf-8", "replace") for r in answer]
    return [r.to_text() for r in answer]


def _domain(host: str) -> str:
    try:
        ipaddress.ip_address(host)
        return ""
    except ValueError:
        pass
    host = host.lower().rstrip(".").removeprefix("www.")
    return host if "." in host and not host.endswith((".local", ".localhost", ".test", ".invalid")) else ""


def run(ctx) -> list[Finding]:
    domain = _domain(ctx.host)
    if not domain:
        return []
    out: list[Finding] = []
    failed: list[str] = []

    def add(fid, title, sev, desc, fix, evidence=""):
        out.append(Finding(fid, title, sev, CAT, desc, fix, evidence=evidence, location=f"Zone DNS du domaine {domain}"))

    txt = lookup(domain, "TXT")
    if txt is None:
        failed.append("SPF")
    else:
        spf = [t for t in txt if t.lower() == "v=spf1" or t.lower().startswith("v=spf1 ")]
        if not spf:
            add("MAIL-SPF-MISSING", "Aucun enregistrement SPF", "medium",
                f"{domain} n'indique pas quels serveurs peuvent envoyer ses e-mails.", "Publier un enregistrement SPF terminé par -all.")
        elif any(x in spf[0].lower().split() for x in ("+all", "all", "?all")):
            add("MAIL-SPF-OPEN", "SPF trop permissif", "medium", "L'enregistrement autorise n'importe quel serveur.",
                "Remplacer la fin par -all (ou ~all).", spf[0])

    # DMARC : un sous-domaine hérite de l'enregistrement du domaine parent.
    labels = domain.split(".")
    dmarc, unknown = [], False
    for i in range(len(labels) - 1):
        records = lookup("_dmarc." + ".".join(labels[i:]), "TXT")
        if records is None:
            unknown = True
            break
        dmarc = [t for t in records if t.lower().startswith("v=dmarc1")]
        if dmarc:
            break
    if unknown:
        failed.append("DMARC")
    elif not dmarc:
        add("MAIL-DMARC-MISSING", "Aucune politique DMARC", "medium", "Les e-mails usurpant ce domaine ne sont pas rejetés.",
            "Publier un enregistrement DMARC sur _dmarc.")
    elif "p=none" in dmarc[0].lower().replace(" ", "").split(";"):
        add("MAIL-DMARC-NONE", "DMARC en simple observation (p=none)", "low", "La politique ne bloque aucun e-mail frauduleux.",
            "Passer à p=quarantine puis p=reject après analyse des rapports.", dmarc[0])

    if lookup(domain, "CAA") == []:
        add("MAIL-CAA", "Aucun enregistrement CAA", "info", "Toute autorité de certification peut émettre un certificat pour ce domaine.",
            'Ajouter par exemple : CAA 0 issue "letsencrypt.org"')
    if failed:
        add("MAIL-UNKNOWN", "Vérification DNS incomplète", "info", f"Résolution impossible pour : {', '.join(failed)}.", "")
    return out
