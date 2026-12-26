"""Tests des nouveautés v0.5 : découverte de contenu, audit d'empreintes, services SSH/Telnet/FTP."""
import socket
import threading

import pytest

from test_scan import AUTH, https_target  # noqa: F401
from webscan.checks import netservices
from webscan.context import ScanContext
from webscan.enrich import enrich
from webscan.scanner import run_scan


@pytest.fixture(scope="module")
def pentest_result(https_target):  # noqa: F811
    return run_scan(https_target, AUTH, profile="pentest", rate=200,
                    options={"offline": True, "max_requests": 4000}, log=lambda m: None)


def test_content_discovery(pentest_result):
    ids = {f["id"] for f in pentest_result["findings"]}
    assert "DISC-PATHS" in ids
    disc = next(f for f in pentest_result["findings"] if f["id"] == "DISC-PATHS")
    assert disc["details"]  # liste des chemins trouvés
    assert any("config.php" in d["Chemin"] for d in disc["details"])
    assert disc["attack"] and disc["example"] and disc["owasp"]


def test_hash_audit_cracks_weak_password(pentest_result):
    ids = {f["id"] for f in pentest_result["findings"]}
    assert "HASH-EXPOSED" in ids and "HASH-WEAK" in ids
    weak = next(f for f in pentest_result["findings"] if f["id"] == "HASH-WEAK")
    assert weak["severity"] == "critical" and weak["attack"] and weak["tips"] and weak["owasp"]
    # Le mot de passe retrouvé ne doit jamais apparaître en clair dans le rapport.
    assert "password" not in weak["evidence"] and "password" not in weak["description"]


def _fake_server(responder):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]

    def loop():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                break
            threading.Thread(target=responder, args=(conn,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return srv, port


def _ssh(conn):
    try:
        conn.sendall(b"SSH-2.0-OpenSSH_6.6p1 Ubuntu-2ubuntu2\r\n")
        conn.recv(256)
    except OSError:
        pass
    finally:
        conn.close()


def _telnet(conn):
    try:
        conn.sendall(b"\xff\xfd\x18Ubuntu 18.04 LTS\r\nlogin: ")
    except OSError:
        pass
    finally:
        conn.close()


def _ftp_anon(conn):
    try:
        conn.sendall(b"220 lab FTP ready\r\n")
        while True:
            data = conn.recv(256)
            if not data:
                break
            up = data.upper()
            if up.startswith(b"USER"):
                conn.sendall(b"331 need password\r\n")
            elif up.startswith(b"PASS"):
                conn.sendall(b"230 anonymous login ok\r\n")
            elif up.startswith(b"QUIT"):
                conn.sendall(b"221 bye\r\n")
                break
            else:
                conn.sendall(b"200 ok\r\n")
    except OSError:
        pass
    finally:
        conn.close()


def _run_netservices(ssh_port=0, telnet_port=0, ftp_port=0):
    ctx = ScanContext(target="http://127.0.0.1/", client=None,
                      options={"ssh_port": ssh_port, "telnet_port": telnet_port,
                               "ftp_port": ftp_port, "service_timeout": 3.0})
    findings = netservices.run(ctx)
    enrich(findings, ctx.target)  # ajoute attaque / OWASP / fiches comme dans un vrai scan
    return {f.id: f for f in findings}


def test_ssh_banner_and_old_version():
    srv, port = _fake_server(_ssh)
    try:
        found = _run_netservices(ssh_port=port)
    finally:
        srv.close()
    assert "SSH-BANNER" in found and "SSH-OLD" in found
    f = found["SSH-OLD"]
    assert f.severity == "medium" and f.attack and f.tips and f.owasp


def test_telnet_exposed():
    srv, port = _fake_server(_telnet)
    try:
        found = _run_netservices(telnet_port=port)
    finally:
        srv.close()
    assert "TELNET-OPEN" in found and found["TELNET-OPEN"].severity == "high"
    assert found["TELNET-OPEN"].attack and found["TELNET-OPEN"].owasp


def test_ftp_anonymous_allowed():
    srv, port = _fake_server(_ftp_anon)
    try:
        found = _run_netservices(ftp_port=port)
    finally:
        srv.close()
    assert "FTP-BANNER" in found and "FTP-ANON" in found
    assert found["FTP-ANON"].severity == "high" and found["FTP-ANON"].attack and found["FTP-ANON"].tips
