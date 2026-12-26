from __future__ import annotations

import argparse
import datetime as dt
import getpass
import sys
import webbrowser
from pathlib import Path

from . import __version__, external
from .report import write_reports
from .scanner import PROFILES, normalize_target, run_scan

BANNER = f"""WebScan {__version__} : scanner de sécurité web non destructif
N'utilisez cet outil que sur des sites que vous possédez ou que vous êtes explicitement autorisé à tester.
Scanner un système sans autorisation est illégal dans la plupart des pays (ex. art. 323-1 du Code pénal en France).
"""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="webscan", description="Scanner de sécurité web non destructif avec rapport HTML/JSON/PDF.")
    sub = p.add_subparsers(dest="cmd")

    s = sub.add_parser("scan", help="Scanner une cible")
    s.add_argument("target", help="URL ou domaine (ex. https://monsite.fr)")
    s.add_argument("--profile", choices=list(PROFILES), default="full",
                   help="passive (page d'accueil seule), quick, standard, full (défaut), "
                        "pentest (+ découverte de contenu, pages sensibles, CSRF, LFI, API, JWT, IDOR, audit d'empreintes), "
                        "ou deep (profil approfondi : tout pentest + énumération des sous-domaines et prise de contrôle, "
                        "dictionnaires étendus — plus lent et plus intrusif, cibles autorisées uniquement)")
    s.add_argument("--rate", type=float, default=5.0, help="Requêtes par seconde maximum (défaut : 5)")
    s.add_argument("--max-pages", type=int, default=30, help="Pages explorées au maximum (défaut : 30)")
    s.add_argument("--max-requests", type=int, default=1500, help="Budget total de requêtes (défaut : 1500)")
    s.add_argument("--tools", default="auto",
                   help="Outils externes : auto (nuclei, nmap, testssl s'ils sont installés), none, ou liste ex. nuclei,zap")
    s.add_argument("--header", action="append", default=[], help="En-tête supplémentaire, ex. 'Cookie: session=...' (répétable)")
    s.add_argument("--offline", action="store_true", help="Ne pas interroger OSV.dev ni la NVD pour les CVE")
    s.add_argument("--nuclei-info", action="store_true", help="Inclure les modèles nuclei de sévérité info (beaucoup plus long)")
    s.add_argument("--nuclei-tags", default="", help="Limiter nuclei à certaines familles, ex. cve,exposures,misconfig")
    s.add_argument("--nuclei-severity", default="", help="Sévérités nuclei à inclure, ex. high,critical (défaut : low..critical)")
    s.add_argument("--nuclei-templates", default="", help="Dossier de modèles nuclei personnalisés à ajouter")
    s.add_argument("--nuclei-update", action="store_true", help="Mettre à jour les modèles nuclei avant le scan (CVE récentes)")
    s.add_argument("--aggressive", action="store_true",
                   help="Active les tests intrusifs non destructifs (SQLi aveugle booléenne/temporelle, injection de commande, sonde IDOR). À n'utiliser que sur vos cibles autorisées.")
    s.add_argument("--sql-delay", type=int, default=4, help="Délai (s) des tests SQLi temporels en mode agressif (défaut : 4)")
    s.add_argument("--tool-timeout", type=int, default=3600, help="Durée maximale par outil externe en secondes (défaut : 3600)")
    s.add_argument("--ssrf-callback", default="", help="URL de rappel hors bande pour les SSRF aveugles (interactsh, Burp Collaborator…)")
    s.add_argument("--client", default="", help="Nom du client, affiché en couverture du rapport")
    s.add_argument("--prepared-by", default="", help="Votre nom ou société, affiché en couverture du rapport")
    s.add_argument("--rfi-url", default="", help="URL d'un fichier témoin que vous hébergez, pour tester l'inclusion distante (profil pentest)")
    s.add_argument("--format", default="html,json", help="Formats : html,json,csv,pdf (défaut : html,json)")
    s.add_argument("-o", "--output", default="reports", help="Dossier des rapports (défaut : ./reports)")
    s.add_argument("--open", action="store_true", help="Ouvrir le rapport HTML à la fin")
    s.add_argument("--i-am-authorized", action="store_true",
                   help="Confirme que vous êtes autorisé à scanner la cible (sinon une confirmation interactive est demandée)")
    s.add_argument("--authorized-by", default="", help="Nom de la personne qui atteste l'autorisation (apparaît dans le rapport)")

    c = sub.add_parser("compare", help="Contre-vérification : comparer deux rapports JSON (avant / après)")
    c.add_argument("old", help="Rapport JSON avant correction")
    c.add_argument("new", help="Rapport JSON après correction")
    c.add_argument("-o", "--output", default="reports")

    g = sub.add_parser("gui", help="Lancer l'interface graphique (dans le navigateur)")
    g.add_argument("--port", type=int, default=8765)
    g.add_argument("--no-browser", action="store_true")

    sub.add_parser("tools", help="Afficher les outils externes détectés")
    it = sub.add_parser("install-tools", help="Installer nuclei, nmap, testssl.sh et l'image ZAP")
    it.add_argument("names", nargs="*", default=[], metavar="OUTIL",
                    help="nuclei, nmap, testssl, zap (défaut : tous)")
    p.add_argument("--version", action="version", version=__version__)
    return p


def confirm_authorization(target: str, flag: bool, name: str) -> dict:
    host = normalize_target(target).split("/")[2].split(":")[0]
    if not flag:
        if not sys.stdin.isatty():
            raise SystemExit("Confirmation requise : relancez avec --i-am-authorized si vous êtes autorisé à scanner cette cible.")
        print(BANNER)
        answer = input(f"Pour confirmer que vous êtes autorisé à tester {host}, retapez le nom d'hôte : ").strip()
        if answer.lower() != host.lower():
            raise SystemExit("Confirmation incorrecte, scan annulé.")
    return {"confirmed": True, "name": name or getpass.getuser(),
            "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "note": "attestation via la ligne de commande"}


def cmd_scan(args) -> int:
    auth = confirm_authorization(args.target, args.i_am_authorized, args.authorized_by)
    avail = external.available()
    if args.tools == "auto":
        tools = [t for t in ("nmap", "nuclei", "testssl") if avail[t]]
    elif args.tools == "none":
        tools = []
    else:
        tools = [t.strip() for t in args.tools.split(",") if t.strip() in external.TOOLS]
    headers = {}
    for h in args.header:
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()
    result = run_scan(args.target, auth, profile=args.profile, rate=args.rate, max_pages=args.max_pages, tools=tools,
                      options={"offline": args.offline, "max_requests": args.max_requests, "headers": headers,
                               "ssrf_callback": args.ssrf_callback, "nuclei_info": args.nuclei_info,
                               "tool_timeout": args.tool_timeout, "aggressive": args.aggressive,
                               "sql_delay": args.sql_delay, "nuclei_tags": args.nuclei_tags,
                               "nuclei_severity": args.nuclei_severity, "nuclei_templates": args.nuclei_templates,
                               "nuclei_update": args.nuclei_update, "rfi_url": args.rfi_url,
                               "client": args.client, "prepared_by": args.prepared_by})
    files = write_reports(result, args.output, formats=[f.strip() for f in args.format.split(",")])
    c = result["counts"]
    print(f"\nNote : {result['grade']} ({result['score']}/100)  critiques {c['critical']} · élevées {c['high']} · "
          f"moyennes {c['medium']} · faibles {c['low']} · info {c['info']}")
    for k, v in files.items():
        print(f"{k:>9} : {v}")
    if args.open and "html" in files:
        webbrowser.open(Path(files["html"]).resolve().as_uri())
    return 2 if c["critical"] or c["high"] else 0


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "scan":
        return cmd_scan(args)
    if args.cmd == "compare":
        from .compare import write_comparison
        try:
            diff, path = write_comparison(args.old, args.new, args.output)
        except (ValueError, OSError, KeyError) as exc:
            raise SystemExit(f"Comparaison impossible : {exc}")
        print(f"Disparus : {len(diff['fixed'])} · toujours présents : {len(diff['remaining'])} · nouveaux : {len(diff['added'])}")
        for w in diff["warnings"]:
            print(f"Attention : {w}")
        print(f"     html : {path}")
        return 0
    if args.cmd == "gui":
        from .gui import serve
        serve(port=args.port, open_browser=not args.no_browser)
        return 0
    if args.cmd == "tools":
        for k, v in external.describe().items():
            print(f"{k:>8} : {v}")
        return 0
    if args.cmd == "install-tools":
        from .installer import install
        bad = [n for n in args.names if n not in external.TOOLS]
        if bad:
            raise SystemExit(f"Outil inconnu : {', '.join(bad)} (choix : {', '.join(external.TOOLS)})")
        res = install(args.names or None)
        return 0 if all(res.values()) else 1
    build_parser().print_help()
    return 0
