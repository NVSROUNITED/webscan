"""Contre-vérification : compare deux rapports JSON (avant / après correction)."""
from __future__ import annotations

import json
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .models import SEVERITIES, SEVERITY_LABELS


def compare(old: dict, new: dict) -> dict:
    if old.get("host") != new.get("host"):
        raise ValueError(f"Les rapports ne concernent pas le même site ({old.get('host')} / {new.get('host')}).")

    def index(report):
        return {(f["id"], f.get("location") or f.get("url", ""), f["title"].split(" : ")[0]): f
                for f in report["findings"] if f["severity"] != "info"}

    a, b = index(old), index(new)
    order = lambda f: SEVERITIES.index(f["severity"])
    missing = sorted(set(old.get("modules", [])) - set(new.get("modules", [])))
    incomplete = bool(missing or new.get("errors") or any(f["id"] == "EXPO-CHALLENGE" for f in new["findings"]))
    warnings = []
    if missing:
        warnings.append("Modules non relancés : " + ", ".join(missing))
    if new.get("errors"):
        warnings.append("Le nouveau scan contient des erreurs : " + " ; ".join(new["errors"][:3]))
    if any(f["id"] == "EXPO-CHALLENGE" for f in new["findings"]):
        warnings.append("Le nouveau scan a été bloqué par une protection anti-robot.")
    return {
        "old": old, "new": new, "warnings": warnings, "incomplete": incomplete,
        "fixed": sorted((a[k] for k in a.keys() - b.keys()), key=order),
        "added": sorted((b[k] for k in b.keys() - a.keys()), key=order),
        "remaining": sorted((b[k] for k in a.keys() & b.keys()), key=order),
    }


def write_comparison(old_path: str, new_path: str, out_dir: str) -> tuple[dict, str]:
    old, new = (json.loads(Path(p).read_text(encoding="utf-8")) for p in (old_path, new_path))
    diff = compare(old, new)
    env = Environment(loader=FileSystemLoader(Path(__file__).parent / "templates"), autoescape=select_autoescape(["html"]))
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"retest_{new['host']}_{new['started'].replace(':', '').replace('-', '')[:15]}.html"
    path.write_text(env.get_template("compare.html").render(d=diff, labels=SEVERITY_LABELS), encoding="utf-8")
    return diff, str(path)
