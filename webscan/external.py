"""Intégration des outils open source nuclei, nmap, testssl.sh et OWASP ZAP.

Les outils sont cherchés dans le PATH puis dans le dossier privé de WebScan (~/.webscan/bin),
où « webscan install-tools » les installe. testssl.sh et ZAP peuvent aussi tourner via Docker.
"""
from __future__ import annotations

import json
import os
import platform
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from functools import lru_cache
from pathlib import Path

from .models import Finding

TOOLS = ("nuclei", "nmap", "testssl", "zap")
HOME = Path(os.environ.get("WEBSCAN_HOME", Path.home() / ".webscan"))
BIN = HOME / "bin"
TESTSSL_DIR = HOME / "testssl"
IS_WIN = platform.system() == "Windows"
EXE = ".exe" if IS_WIN else ""
ZAP_IMAGE = "ghcr.io/zaproxy/zaproxy:stable"
TESTSSL_IMAGE = "ghcr.io/testssl/testssl.sh:3.2"
SEV_MAP = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "info": "info",
           "unknown": "info", "warn": "low", "ok": None, "debug": None}
NO_WINDOW = 0x08000000 if IS_WIN else 0  # CREATE_NO_WINDOW


def which(name: str) -> str | None:
    local = BIN / (name + EXE)
    if local.exists():
        return str(local)
    found = shutil.which(name)
    if found:
        return found
    if IS_WIN and name == "nmap":
        for base in (os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"), os.environ.get("ProgramFiles", r"C:\Program Files")):
            p = Path(base) / "Nmap" / "nmap.exe"
            if p.exists():
                return str(p)
    return None


def bash() -> str | None:
    if not IS_WIN:
        return shutil.which("bash")
    for p in (r"C:\Program Files\Git\bin\bash.exe", r"C:\Program Files (x86)\Git\bin\bash.exe"):
        if Path(p).exists():
            return p
    return None  # le bash de WSL ne voit pas les chemins Windows de la même façon : on préfère Docker


@lru_cache(maxsize=1)
def docker_ok() -> bool:
    if not shutil.which("docker"):
        return False
    try:
        return subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"], capture_output=True, timeout=15,
                              creationflags=NO_WINDOW).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def testssl_cmd() -> list[str] | None:
    script = shutil.which("testssl.sh") or shutil.which("testssl")
    if not script and (TESTSSL_DIR / "testssl.sh").exists():
        script = str(TESTSSL_DIR / "testssl.sh")
    if script:
        if IS_WIN or not os.access(script, os.X_OK):
            b = bash()
            return [b, script] if b else None
        return [script]
    if docker_ok():
        return ["docker", "run", "--rm", "-v", f"{tempfile.gettempdir()}:/data", TESTSSL_IMAGE]
    return None


def available(refresh: bool = False) -> dict[str, bool]:
    if refresh:
        docker_ok.cache_clear()
    return {"nuclei": which("nuclei") is not None, "nmap": which("nmap") is not None,
            "testssl": testssl_cmd() is not None, "zap": docker_ok()}


def describe() -> dict[str, str]:
    a = available()
    t = testssl_cmd() or []
    return {
        "nuclei": which("nuclei") or "absent",
        "nmap": which("nmap") or "absent",
        "testssl": ("Docker" if t and t[0] == "docker" else " ".join(t)) or "absent",
        "zap": "Docker (image ZAP)" if a["zap"] else ("Docker installé mais non démarré" if shutil.which("docker") else "Docker absent"),
    }


def _run(cmd: list[str], timeout: int, log) -> subprocess.CompletedProcess | None:
    log("  $ " + " ".join(cmd))
    try:
        return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                              timeout=timeout, creationflags=NO_WINDOW)
    except (subprocess.TimeoutExpired, OSError) as exc:
        log(f"  échec : {exc}")
        return None


def _docker_target(url: str) -> str:
    """Dans Docker Desktop, « localhost » désigne le conteneur : on passe par host.docker.internal."""
    if platform.system() != "Linux":
        return re.sub(r"//(localhost|127\.0\.0\.1)([:/])", r"//host.docker.internal\2", url)
    return url


def _docker_net() -> list[str]:
    return ["--network", "host"] if platform.system() == "Linux" else []


def run_nuclei(ctx) -> list[Finding]:
    rate = max(1, int(ctx.options.get("rate", 5)))
    nuclei = which("nuclei")
    # Mise à jour optionnelle des modèles pour couvrir les CVE très récentes (« zero-day » publiées).
    if ctx.options.get("nuclei_update"):
        _run([nuclei, "-update-templates", "-duc"], timeout=600, log=ctx.log)
    severity = (ctx.options.get("nuclei_severity") or "").strip() or (
        "info,low,medium,high,critical" if ctx.options.get("nuclei_info") else "low,medium,high,critical")
    cmd = [nuclei, "-u", ctx.target, "-jsonl", "-silent", "-nc", "-duc", "-rl", str(rate), "-c", "5",
           # On exclut TOUJOURS les modèles destructifs/intrusifs (usage responsable).
           "-etags", "dos,intrusive,fuzz,bruteforce,brute-force", "-timeout", "7",
           "-severity", severity]
    # Filtrage par tags (ex. cve, exposures, misconfig, tech) pour cibler certaines familles.
    tags = (ctx.options.get("nuclei_tags") or "").strip()
    if tags:
        cmd += ["-tags", tags]
    # Dossier de modèles personnalisés (ex. règles maison pour une CVE récente non encore publiée).
    templates = (ctx.options.get("nuclei_templates") or "").strip()
    if templates and Path(templates).exists():
        cmd += ["-t", templates]
    p = _run(cmd, timeout=int(ctx.options.get("tool_timeout", 3600)), log=ctx.log)
    out = []
    if not p:
        return out
    grouped: dict[str, Finding] = {}
    for line in p.stdout.splitlines():
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            continue
        tid = d.get("template-id", "")
        if tid in grouped:  # un même modèle peut correspondre plusieurs fois (ex. un en-tête manquant par ligne)
            extra = str(d.get("matcher-name") or d.get("matched-at") or "")
            if extra and extra not in grouped[tid].evidence:
                grouped[tid].evidence = (grouped[tid].evidence + "\n" + extra).strip()
            continue
        info = d.get("info", {})
        refs = info.get("reference") or []
        cls = info.get("classification") or {}
        cves = cls.get("cve-id") or []
        grouped[tid] = Finding(f"NUCLEI-{tid}", info.get("name", tid),
                           SEV_MAP.get(info.get("severity", "info"), "info") or "info", "nuclei",
                           (info.get("description", "") or "Détecté par un modèle nuclei.").strip(),
                           (info.get("remediation", "") or "Voir les références du modèle.").strip(),
                           evidence="\n".join(filter(None, [", ".join(cves) if isinstance(cves, list) else str(cves),
                                                            str(d.get("extracted-results") or d.get("matcher-name") or "")])),
                           url=d.get("matched-at", ""), references=refs if isinstance(refs, list) else [refs], source="nuclei")
    out = list(grouped.values())
    for f in out:  # ne jamais recopier de secrets extraits (ex. contenu d'un .env) dans le rapport
        f.evidence = re.sub(r"(?m)([A-Za-z0-9_.-]{2,60}\s*[=:]\s*)\S[^\n,\]]*", r"\1****", f.evidence)
    if p.returncode not in (0, None) and not out:
        ctx.log("  " + (p.stderr or "")[-500:])
    return out


def run_nmap(ctx) -> list[Finding]:
    cmd = [which("nmap"), "-sV", "-T3", "--top-ports", "200", "--open", "-Pn", "-oX", "-", ctx.host]
    if IS_WIN or (hasattr(os, "geteuid") and os.geteuid() != 0):
        cmd[1:1] = ["-sT", "--unprivileged"]  # pas besoin de droits administrateur ni de Npcap brut
    p = _run(cmd, timeout=int(ctx.options.get("tool_timeout", 3600)), log=ctx.log)
    if not p or not p.stdout.strip():
        if p:
            ctx.log("  " + (p.stderr or "")[-500:])
        return []
    try:
        root = ET.fromstring(p.stdout)
    except ET.ParseError:
        return []
    lines = []
    for port in root.iter("port"):
        svc = port.find("service")
        entry = {"port": int(port.get("portid")), "proto": port.get("protocol"),
                 "name": svc.get("name", "") if svc is not None else "", "product": svc.get("product", "") if svc is not None else "",
                 "version": svc.get("version", "") if svc is not None else "", "extra": svc.get("extrainfo", "") if svc is not None else ""}
        ctx.services.append(entry)
        lines.append(f"{entry['port']}/{entry['proto']}  {entry['name']}  {entry['product']} {entry['version']} {entry['extra']}".rstrip())
    return [Finding("NMAP-SERVICES", "Services et versions détectés par nmap", "info", "nmap",
                    "Ports ouverts et versions identifiées par nmap -sV (200 ports les plus courants). Les versions des serveurs web sont "
                    "analysées dans la section « Serveur web et version ».",
                    "Fermer tout service qui n'a pas besoin d'être public et maintenir les versions à jour.",
                    evidence="\n".join(lines) or "aucun port ouvert", source="nmap")]


def run_testssl(ctx) -> list[Finding]:
    if not ctx.is_https:
        return []
    base = testssl_cmd()
    with tempfile.TemporaryDirectory(dir=tempfile.gettempdir()) as d:
        name = "testssl.json"
        if base[0] == "docker":
            os.chmod(d, 0o777)
            target = _docker_target(f"https://{ctx.host}:{ctx.port}").replace("https://", "")
            cmd = ["docker", "run", "--rm", *_docker_net(), "-v", f"{d}:/data", TESTSSL_IMAGE,
                   "--quiet", "--sneaky", "--warnings", "batch", "--jsonfile", f"/data/{name}", target]
        else:
            cmd = [*base, "--quiet", "--sneaky", "--warnings", "batch", "--jsonfile", str(Path(d) / name), f"{ctx.host}:{ctx.port}"]
        p = _run(cmd, timeout=int(ctx.options.get("tool_timeout", 3600)), log=ctx.log)
        path = Path(d) / name
        if not path.exists():
            if p:
                ctx.log("  testssl n'a pas produit de résultat : " + re.sub(r"\x1b\[[0-9;]*m", "", (p.stdout + p.stderr))[-400:].strip())
            return []
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    out = []
    for item in data if isinstance(data, list) else data.get("scanResult", []):
        sev = SEV_MAP.get(str(item.get("severity", "")).lower())
        if sev in (None, "info") or str(item.get("id", "")).startswith(("engine_problem", "scanProblem", "pre_", "optimal_proto", "security_headers", "HSTS")):
            continue  # problèmes propres à l'outil, pas au serveur
        out.append(Finding(f"TESTSSL-{item.get('id')}", f"testssl : {item.get('id')}", sev, "testssl.sh",
                           item.get("finding", ""), "Voir https://testssl.sh pour l'explication et la correction de ce point.",
                           evidence=" ".join(filter(None, [item.get("cve", ""), item.get("cwe", "")])), source="testssl.sh"))
    return out


def run_zap(ctx) -> list[Finding]:
    with tempfile.TemporaryDirectory(dir=tempfile.gettempdir()) as d:
        os.chmod(d, 0o777)
        _run(["docker", "run", "--rm", *_docker_net(), "-v", f"{d}:/zap/wrk:rw", ZAP_IMAGE,
              "zap-baseline.py", "-t", _docker_target(ctx.target), "-J", "zap.json", "-m", "3", "-I"],
             timeout=int(ctx.options.get("tool_timeout", 3600)), log=ctx.log)
        path = Path(d) / "zap.json"
        if not path.exists():
            return []
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    risk = {"3": "high", "2": "medium", "1": "low", "0": "info"}
    out = []
    for site in data.get("site", []):
        for a in site.get("alerts", []):
            inst = a.get("instances", [])
            out.append(Finding(f"ZAP-{a.get('pluginid')}", a.get("alert") or a.get("name", ""), risk.get(str(a.get("riskcode")), "info"),
                               "OWASP ZAP", _strip(a.get("desc", "")), _strip(a.get("solution", "")),
                               evidence="\n".join(i.get("uri", "") for i in inst[:10]),
                               references=[r for r in _strip(a.get("reference", "")).split() if r.startswith("http")][:5],
                               source="OWASP ZAP"))
    return out


def _strip(html: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html or "")).strip()


RUNNERS = {"nuclei": run_nuclei, "nmap": run_nmap, "testssl": run_testssl, "zap": run_zap}
