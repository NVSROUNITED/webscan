"""Interface graphique locale : petite application web servie sur 127.0.0.1 uniquement."""
from __future__ import annotations

import datetime as dt
import secrets
import threading
import uuid
import webbrowser
from pathlib import Path

from flask import Flask, abort, jsonify, render_template, request, send_file

from . import __version__, external
from .report import render_html, write_reports
from .scanner import normalize_target, run_scan

REPORT_DIR = Path.cwd() / "reports"
TOKEN = secrets.token_urlsafe(24)  # protège contre les requêtes forgées par d'autres sites (CSRF)
ALLOWED_HOSTS = {"127.0.0.1", "localhost"}

app = Flask(__name__, template_folder=str(Path(__file__).parent / "templates"))
JOBS: dict[str, dict] = {}


@app.before_request
def _guard():
    host = (request.host or "").rsplit(":", 1)[0]
    if host not in ALLOWED_HOSTS:  # anti DNS rebinding
        abort(403)
    if request.method == "POST" and request.headers.get("X-WebScan-Token") != TOKEN:
        abort(403)


@app.get("/")
def index():
    return render_template("gui.html", token=TOKEN, version=__version__, tools=external.available(refresh=True))


@app.post("/api/scan")
def start_scan():
    data = request.get_json(force=True) or {}
    try:
        target = normalize_target(data.get("target", ""))
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    host = target.split("/")[2].split(":")[0].lower()
    if not data.get("authorized") or data.get("confirm_host", "").strip().lower() != host:
        return jsonify(error="Cochez l'attestation et retapez exactement le nom d'hôte pour confirmer votre autorisation."), 400
    auth = {"confirmed": True, "name": (data.get("name") or "").strip()[:100],
            "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), "note": "attestation via l'interface graphique"}
    job_id = uuid.uuid4().hex[:12]
    job = {"id": job_id, "target": target, "status": "running", "log": [], "progress": 0, "files": {}, "result": None, "tests": {}}
    JOBS[job_id] = job

    def log(msg):
        job["log"].append(str(msg))

    def progress(done, total, msg):
        job["progress"] = int(done * 100 / max(total, 1))

    def on_test(name, status, found=()):
        job["tests"][name] = {"name": name, "status": status,
                              "findings": [{"title": f.title, "severity": f.severity} for f in found if f.severity != "info"]}

    def on_request(method, url, code):
        job["log"].append(f"    {method} {url[:220]}  → {code}")

    def worker():
        try:
            rate = min(max(float(data.get("rate", 5)), 0.5), 20)
            result = run_scan(target, auth, profile=data.get("profile", "full"), rate=rate,
                              max_pages=min(int(data.get("max_pages", 30)), 200),
                              tools=[t for t in data.get("tools", []) if t in external.TOOLS],
                              options={"offline": bool(data.get("offline")),
                                       "ssrf_callback": (data.get("ssrf_callback") or "").strip()[:300],
                                       "aggressive": bool(data.get("aggressive")),
                                       "client": (data.get("client") or "").strip()[:120],
                                       "prepared_by": (data.get("name") or "").strip()[:120]},
                              log=log, progress=progress, on_test=on_test, on_request=on_request)
            job["files"] = write_reports(result, REPORT_DIR, formats=("html", "json", "csv", "pdf") if data.get("pdf") else ("html", "json", "csv"))
            job["result"] = {k: result[k] for k in ("grade", "score", "counts")}
            job["status"] = "done"
            job["progress"] = 100
            log("Scan terminé.")
        except Exception as exc:
            job["status"] = "error"
            log(f"ERREUR : {exc}")

    threading.Thread(target=worker, daemon=True).start()
    return jsonify(id=job_id)


@app.post("/api/install-tools")
def install_tools():
    from .installer import install
    names = [t for t in (request.get_json(force=True) or {}).get("tools", []) if t in external.TOOLS] or None
    job_id = uuid.uuid4().hex[:12]
    job = {"id": job_id, "target": "", "status": "running", "log": [], "progress": 0, "files": {}, "result": None}
    JOBS[job_id] = job

    def worker():
        try:
            res = install(names, log=lambda m: job["log"].append(str(m)))
            job["result"] = {"installed": res, "tools": external.available(refresh=True)}
            job["status"] = "done"
        except Exception as exc:
            job["log"].append(f"ERREUR : {exc}")
            job["status"] = "error"
        job["progress"] = 100

    threading.Thread(target=worker, daemon=True).start()
    return jsonify(id=job_id)


@app.get("/api/scan/<job_id>")
def job_status(job_id):
    job = JOBS.get(job_id) or abort(404)
    since = int(request.args.get("since", 0))
    return jsonify(status=job["status"], progress=job["progress"], log=job["log"][since:since + 500], next=min(len(job["log"]), since + 500),
                   total=len(job["log"]), tests=list(job.get("tests", {}).copy().values()),
                   result=job["result"], files={k: Path(v).name for k, v in job["files"].items() if not k.endswith("_error")},
                   pdf_error=job["files"].get("pdf_error"))


@app.get("/reports")
def list_reports():
    REPORT_DIR.mkdir(exist_ok=True)
    files = sorted(REPORT_DIR.glob("webscan_*.html"), key=lambda p: p.stat().st_mtime, reverse=True)
    return jsonify([{"name": p.name, "date": dt.datetime.fromtimestamp(p.stat().st_mtime).strftime("%Y-%m-%d %H:%M")} for p in files[:50]])


@app.get("/reports/<name>")
def get_report(name):
    path = (REPORT_DIR / name).resolve()
    if path.parent != REPORT_DIR.resolve() or not path.exists() or not name.startswith("webscan_"):
        abort(404)
    return send_file(path, as_attachment=request.args.get("download") == "1")


def serve(port: int = 8765, open_browser: bool = True) -> None:
    url = f"http://127.0.0.1:{port}/"
    print(f"WebScan {__version__} – interface disponible sur {url}  (Ctrl+C pour arrêter)")
    if open_browser:
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    app.run(host="127.0.0.1", port=port, debug=False, threaded=True)
