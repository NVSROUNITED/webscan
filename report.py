from __future__ import annotations

import json
from collections import OrderedDict
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .models import SEVERITIES, SEVERITY_LABELS

TEMPLATES = Path(__file__).parent / "templates"


def render_html(result: dict) -> str:
    env = Environment(loader=FileSystemLoader(TEMPLATES), autoescape=select_autoescape(["html"]))
    by_cat: OrderedDict[str, list] = OrderedDict()
    for f in result["findings"]:
        by_cat.setdefault(f["category"], []).append(f)
    return env.get_template("report.html").render(r=result, by_cat=by_cat, severities=SEVERITIES, labels=SEVERITY_LABELS)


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
    if "pdf" in formats:
        try:
            from weasyprint import HTML  # dépendance facultative
            p = Path(f"{base}.pdf")
            HTML(string=html).write_pdf(str(p))
            written["pdf"] = str(p)
        except ImportError:
            written["pdf_error"] = "WeasyPrint non installé (pip install weasyprint) : ouvrez le rapport HTML et utilisez Imprimer > Enregistrer en PDF."
    return written
