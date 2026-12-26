"""Installation des outils externes : « webscan install-tools ».

- nuclei   : binaire officiel téléchargé depuis les releases GitHub de ProjectDiscovery dans ~/.webscan/bin
- nmap     : gestionnaire de paquets du système (winget sous Windows, brew sous macOS, apt/dnf/pacman sous Linux)
- testssl  : code officiel (branche 3.2) dans ~/.webscan/testssl ; sous Windows sans Git Bash, image Docker
- ZAP      : image Docker officielle (ZAP baseline nécessite Docker)
"""
from __future__ import annotations

import io
import os
import platform
import shutil
import stat
import subprocess
import zipfile

import requests

from . import external

GITHUB_API = "https://api.github.com/repos/projectdiscovery/nuclei/releases/latest"
TESTSSL_ZIP = "https://codeload.github.com/testssl/testssl.sh/zip/refs/heads/3.2"


def _arch() -> str:
    m = platform.machine().lower()
    return "arm64" if m in ("arm64", "aarch64") else ("386" if m in ("i386", "i686", "x86") else "amd64")


def _os() -> str:
    return {"Windows": "windows", "Darwin": "macOS", "Linux": "linux"}.get(platform.system(), "linux")


def _sh(cmd: list[str], log, timeout=1800) -> bool:
    log("$ " + " ".join(cmd))
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout,
                           creationflags=external.NO_WINDOW)
    except (OSError, subprocess.TimeoutExpired) as exc:
        log(f"  échec : {exc}")
        return False
    tail = (p.stdout + p.stderr).strip().splitlines()[-3:]
    for line in tail:
        log("  " + line[:200])
    return p.returncode == 0


def install_nuclei(log) -> bool:
    if external.which("nuclei"):
        log("nuclei : déjà installé (" + external.which("nuclei") + ")")
        return True
    r = requests.get(GITHUB_API, timeout=30, headers={"Accept": "application/vnd.github+json"})
    r.raise_for_status()
    rel = r.json()
    want = f"_{_os()}_{_arch()}.zip"
    asset = next((a for a in rel.get("assets", []) if a["name"].startswith("nuclei_") and a["name"].endswith(want)), None)
    if not asset:
        log(f"nuclei : aucun binaire trouvé pour {want}")
        return False
    log(f"nuclei : téléchargement de {asset['name']} ({rel.get('tag_name')})")
    r = requests.get(asset["browser_download_url"], timeout=300)
    r.raise_for_status()
    data = r.content
    external.BIN.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        member = next(n for n in z.namelist() if os.path.basename(n) in ("nuclei", "nuclei.exe"))
        target = external.BIN / os.path.basename(member)
        target.write_bytes(z.read(member))
    target.chmod(target.stat().st_mode | stat.S_IEXEC)
    log(f"nuclei : installé dans {target}")
    log("nuclei : téléchargement des modèles de vulnérabilités (quelques minutes)…")
    _sh([str(target), "-update-templates", "-silent"], log, timeout=900)
    return True


def install_nmap(log) -> bool:
    if external.which("nmap"):
        log("nmap : déjà installé (" + external.which("nmap") + ")")
        return True
    system = platform.system()
    if system == "Windows":
        if not shutil.which("winget"):
            log("nmap : winget absent. Installez Nmap depuis https://nmap.org/download.html#windows")
            return False
        log("nmap : installation via winget (une fenêtre d'autorisation Windows peut s'ouvrir ; acceptez aussi Npcap)")
        ok = _sh(["winget", "install", "-e", "--id", "Insecure.Nmap", "--accept-package-agreements", "--accept-source-agreements"], log)
        return ok or external.which("nmap") is not None
    if system == "Darwin":
        if shutil.which("brew"):
            return _sh(["brew", "install", "nmap"], log)
        log("nmap : installez Homebrew (https://brew.sh) puis « brew install nmap », ou https://nmap.org/download.html")
        return False
    sudo = [] if hasattr(os, "geteuid") and os.geteuid() == 0 else ["sudo", "-n"]
    for mgr, cmd in (("apt-get", ["apt-get", "install", "-y", "nmap"]), ("dnf", ["dnf", "install", "-y", "nmap"]),
                     ("pacman", ["pacman", "-S", "--noconfirm", "nmap"]), ("zypper", ["zypper", "-n", "install", "nmap"])):
        if shutil.which(mgr):
            if mgr == "apt-get":
                _sh(sudo + ["apt-get", "update"], log, timeout=600)
            if _sh(sudo + cmd, log):
                return True
            log(f"nmap : lancez manuellement « sudo {' '.join(cmd)} »")
            return False
    log("nmap : gestionnaire de paquets non reconnu, voir https://nmap.org/download.html")
    return False


def install_testssl(log) -> bool:
    if external.testssl_cmd() and external.testssl_cmd()[0] != "docker":
        log("testssl.sh : déjà installé")
        return True
    if platform.system() == "Windows" and not external.bash():
        if external.docker_ok():
            log("testssl.sh : pas de Git Bash, utilisation de l'image Docker officielle")
            return _sh(["docker", "pull", external.TESTSSL_IMAGE], log)
        log("testssl.sh : nécessite Git Bash (https://git-scm.com/download/win) ou Docker Desktop. Installez l'un des deux puis relancez.")
        return False
    log("testssl.sh : téléchargement de la branche 3.2 (dépôt officiel testssl/testssl.sh)")
    r = requests.get(TESTSSL_ZIP, timeout=300)
    r.raise_for_status()
    data = r.content
    if external.TESTSSL_DIR.exists():
        shutil.rmtree(external.TESTSSL_DIR)
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        root = z.namelist()[0].split("/")[0]
        z.extractall(external.HOME)
    (external.HOME / root).rename(external.TESTSSL_DIR)
    script = external.TESTSSL_DIR / "testssl.sh"
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    log(f"testssl.sh : installé dans {external.TESTSSL_DIR}")
    missing = [b for b in ("hexdump", "dig") if not shutil.which(b)] if platform.system() != "Windows" else []
    if missing:
        log(f"testssl.sh : dépendances manquantes {missing} : sudo apt install bsdextrautils dnsutils  (ou bsdmainutils bind-utils)")
    return True


def install_zap(log) -> bool:
    if not shutil.which("docker"):
        hint = "winget install -e --id Docker.DockerDesktop" if platform.system() == "Windows" else "https://docs.docker.com/get-docker/"
        log(f"ZAP : Docker est requis pour le scan ZAP baseline. Installez Docker Desktop ({hint}), démarrez-le, puis relancez.")
        return False
    if not external.docker_ok():
        log("ZAP : Docker est installé mais ne répond pas. Démarrez Docker Desktop puis relancez.")
        return False
    log("ZAP : téléchargement de l'image officielle (~1,5 Go, une seule fois)")
    return _sh(["docker", "pull", external.ZAP_IMAGE], log, timeout=3600)


INSTALLERS = {"nuclei": install_nuclei, "nmap": install_nmap, "testssl": install_testssl, "zap": install_zap}


def install(tools=None, log=print) -> dict[str, bool]:
    results = {}
    for name in tools or external.TOOLS:
        log(f"=== {name} ===")
        try:
            results[name] = bool(INSTALLERS[name](log))
        except Exception as exc:
            log(f"{name} : erreur {exc}")
            results[name] = False
    external.available(refresh=True)
    log("Résumé : " + ", ".join(f"{k} {'OK' if v else 'à faire'}" for k, v in results.items()))
    return results
