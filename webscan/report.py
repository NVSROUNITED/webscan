from __future__ import annotations

import csv
import json
from collections import OrderedDict
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .models import SEVERITIES, SEVERITY_LABELS

TEMPLATES = Path(__file__).parent / "templates"
PLAN = [("Priorité 1", "à corriger immédiatement (24 à 48 h)", ("critical", "high")),
        ("Priorité 2", "à corriger sous 7 jours", ("medium",)),
        ("Priorité 3", "à corriger sous 30 jours", ("low",))]


def render_html(result: dict) -> str:
    env = Environment(loader=FileSystemLoader(TEMPLATES), autoescape=select_autoescape(["html"]))
    by_cat: OrderedDict[str, list] = OrderedDict()
    for f in result["findings"]:
        by_cat.setdefault(f["category"], []).append(f)
    actionable = [f for f in result["findings"] if f["severity"] != "info"]
    anchors = {id(f): n for n, f in enumerate(actionable, 1)}
    plan = [(title, delay, [(anchors[id(f)], f) for f in actionable if f["severity"] in sevs])
            for title, delay, sevs in PLAN]
    owasp: dict[str, dict] = {}
    for f in actionable:
        if f.get("owasp"):
            row = owasp.setdefault(f["owasp"], {"count": 0, "worst": f["severity"]})
            row["count"] += 1
            row["worst"] = min(row["worst"], f["severity"], key=SEVERITIES.index)
    donut, offset = [], 0.0
    for sev in SEVERITIES[:-1]:
        n = sum(f["severity"] == sev for f in actionable)
        if n:
            share = n * 100 / len(actionable)
            donut.append((sev, share, -offset))
            offset += share
    info = OrderedDict((c, [f for f in items if f["severity"] == "info"]) for c, items in by_cat.items())
    return env.get_template("report.html").render(
        r=result, actionable=actionable, anchors=[(anchors[id(f)], f) for f in actionable], plan=plan,
        owasp=sorted(owasp.items()), donut=donut, info={c: i for c, i in info.items() if i},
        severities=SEVERITIES, labels=SEVERITY_LABELS)


def _cell(value) -> str:
    """Neutralise les formules (le CSV sera ouvert dans un tableur et contient du texte venant du site scanné)."""
    text = str(value or "")
    return "'" + text if text.startswith(("=", "+", "-", "@", "\t", "\r")) else text


def write_csv(result: dict, path: Path) -> None:
    with path.open("w", encoding="utf-8-sig", newline="") as fh:
        w = csv.writer(fh, delimiter=";")
        w.writerow(["N°", "Sévérité", "Problème", "Où", "OWASP", "CWE", "Effort", "Correction", "Responsable", "Statut"])
        rows = [f for f in result["findings"] if f["severity"] != "info"]
        for n, f in enumerate(rows, 1):
            w.writerow([n, SEVERITY_LABELS[f["severity"]], *(_cell(f.get(k)) for k in ("title", "location", "owasp", "cwe", "effort", "remediation")), "", "À faire"])


def write_reports(result: dict, out_dir: str | Path, formats=("html", "json")) -> dict[str, str]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = result["started"].replace(":", "").replace("-", "")[:15]
    base = out_dir / f"webscan_{result['host']}_{stamp}"  # pas de with_suffix : les noms de domaine contiennent des points
    written = {}
    html = render_html(result)
    if "html" in formats:
        p = Path(f"{base}.html")
        p.write_text(html, encoding="utf-8")
        written["html"] = str(p)
    if "json" in formats:
        p = Path(f"{base}.json")
        p.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        written["json"] = str(p)
    if "csv" in formats:
        p = Path(f"{base}.csv")
        write_csv(result, p)
        written["csv"] = str(p)
    if "pdf" in formats:
        try:
            from weasyprint import HTML  # dépendance facultative
            p = Path(f"{base}.pdf")
            HTML(string=html).write_pdf(str(p))
            written["pdf"] = str(p)
        except ImportError:
            written["pdf_error"] = "WeasyPrint non installé (pip install weasyprint) : ouvrez le rapport HTML et utilisez Imprimer > Enregistrer en PDF."
    return written
