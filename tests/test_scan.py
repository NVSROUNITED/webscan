"""Test de bout en bout contre l'application vulnérable locale (aucun accès réseau externe)."""
import datetime as dt
import socket
import sys
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

sys.path.insert(0, str(Path(__file__).parent))
import lab_app  # noqa: E402

from webscan.report import write_reports  # noqa: E402
from webscan.scanner import run_scan  # noqa: E402

AUTH = {"confirmed": True, "name": "pytest", "timestamp": "now"}


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def https_target(tmp_path_factory):
    d = tmp_path_factory.mktemp("cert")
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + dt.timedelta(days=5)).sign(key, hashes.SHA256()))
    (d / "c.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (d / "k.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                                serialization.NoEncryption()))
    port = _free_port()
    srv = lab_app.start(port, str(d / "c.pem"), str(d / "k.pem"))
    yield f"https://127.0.0.1:{port}/"  # pas « localhost » : sous Windows il peut passer par IPv6 (::1)
    srv.shutdown()


def test_requires_authorization():
    with pytest.raises(PermissionError):
        run_scan("https://localhost/", {}, log=lambda m: None)


def test_full_scan_finds_lab_vulnerabilities(https_target, tmp_path):
    result = run_scan(https_target, AUTH, profile="full", rate=100, options={"offline": True}, log=lambda m: None)
    ids = {f["id"] for f in result["findings"]}
    for expected in ("EXPO-ENV", "EXPO-GIT-HEAD", "INJ-SQLI", "INJ-XSS", "INJ-REDIRECT", "CORS-REFLECT",
                     "TLS-CERT-INVALID", "TLS-CERT-EXPIRING", "HDR-CSP-MISSING", "CVE-jquery", "EXPO-DIRLIST",
                     "SRV-apache-CVE", "SRV-php-EOL", "SRV-openssl-EOL", "SSRF-CONFIRMED"):
        assert expected in ids, expected
    apache = next(f for f in result["findings"] if f["id"] == "SRV-apache-CVE")
    assert apache["details"] and "2.4.65" in apache["remediation"] and "Ubuntu" in apache["description"]
    ssrf = next(f for f in result["findings"] if f["id"] == "SSRF-CONFIRMED")
    assert ssrf["severity"] == "critical" and "url" in ssrf["title"]
    env = next(f for f in result["findings"] if f["id"] == "EXPO-ENV")
    assert "hunter2" not in env["evidence"]  # les secrets sont masqués
    files = write_reports(result, tmp_path)
    assert Path(files["html"]).read_text(encoding="utf-8").count("Injection SQL") >= 1


def test_pentest_scan_finds_new_vulnerabilities(https_target):
    result = run_scan(https_target, AUTH, profile="pentest", rate=100, options={"offline": True}, log=lambda m: None)
    ids = {f["id"] for f in result["findings"]}
    for expected in ("CSRF-NOTOKEN", "TRAV-LFI", "API-SWAGGER", "API-GRAPHQL-INTROSPECT", "API-ACTUATOR",
                     "DESER-VIEWSTATE", "DESER-JAVA", "DESER-PHP", "SECRET-EXPOSED", "INJ-DOMXSS",
                     "AUTH-JWT-NONE", "ACCESS-IDOR"):
        assert expected in ids, expected
    # Convention du projet : chaque résultat dit OÙ, COMMENT un attaquant exploite, et des conseils.
    for fid in ("CSRF-NOTOKEN", "TRAV-LFI", "API-ACTUATOR", "DESER-JAVA", "SECRET-EXPOSED", "INJ-DOMXSS"):
        f = next(x for x in result["findings"] if x["id"] == fid)
        assert f["location"] and f["attack"] and f["tips"], fid
    # Le secret doit être masqué dans les preuves.
    secret = next(f for f in result["findings"] if f["id"] == "SECRET-EXPOSED")
    assert "AKIAIOSFODNN7EXAMPLE" not in secret["evidence"]
    trav = next(f for f in result["findings"] if f["id"] == "TRAV-LFI")
    assert trav["severity"] == "critical"


def test_aggressive_scan_finds_blind_injections(https_target):
    result = run_scan(https_target, AUTH, profile="pentest", rate=200,
                      options={"offline": True, "aggressive": True, "sql_delay": 2}, log=lambda m: None)
    ids = {f["id"] for f in result["findings"]}
    for expected in ("AGG-SQLI-BOOL", "AGG-CMDI", "ACCESS-IDOR-OBJ"):
        assert expected in ids, expected
    for fid in ("AGG-SQLI-BOOL", "AGG-CMDI"):
        f = next(x for x in result["findings"] if x["id"] == fid)
        assert f["severity"] == "critical" and f["attack"] and f["tips"], fid
