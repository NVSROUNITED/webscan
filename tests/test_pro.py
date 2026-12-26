"""Tests des fonctions v0.4 (fiches d'attaque, inclusion de fichier, e-mail, contre-vérification, exports)."""
import copy
from urllib.parse import urlparse

import pytest

from test_scan import AUTH, https_target  # noqa: F401
from webscan import playbook
from webscan.checks import email_security
from webscan.compare import compare
from webscan.models import Finding
from webscan.report import render_html, write_reports
from webscan.scanner import run_scan


@pytest.fixture(scope="module")
def result(https_target):  # noqa: F811
    return run_scan(https_target, AUTH, profile="pentest", rate=200,
                    options={"offline": True, "aggressive": True, "sql_delay": 1, "client": "Client <Test>"}, log=lambda m: None)


def test_every_problem_has_attack_example_and_solution(result):
    for f in result["findings"]:
        if f["severity"] != "info":
            missing = [k for k in ("owasp", "attack", "steps", "example", "fix_code", "verify", "effort") if not f[k]]
            assert not missing, (f["id"], missing)


def test_file_inclusion(result):
    ids = {f["id"] for f in result["findings"]}
    assert {"INC-LFI-WRAPPER", "INC-ERROR", "INC-RCE"} <= ids


def test_report_and_csv(result, tmp_path):
    html = render_html(result)
    for text in ("Plan d'action", "OWASP Top 10:2025", "Exemple d'attaque", "Vérifier la correction", "Client &lt;Test&gt;"):
        assert text.replace("'", "&#39;") in html or text in html, text
    hostile = copy.deepcopy(result)
    hostile["findings"][0]["title"] = "=HYPERLINK(1)"
    files = write_reports(hostile, tmp_path, formats=("csv",))
    assert "'=HYPERLINK(1)" in open(files["csv"], encoding="utf-8-sig").read()


def test_examples_are_safe_to_copy():
    f = Finding("EXPO-ENV", "x", "high", "c", "d", url='https://example.com/a";$(id) `x`')
    playbook.apply(f, "https://example.com/")
    assert not any(c in f.example.removeprefix('curl "').removesuffix('"') for c in '";$` ()')


def test_compare_flags_incomplete_retest(result):
    new = copy.deepcopy(result)
    new["findings"] = [f for f in new["findings"] if f["id"] != "EXPO-ENV"]
    d = compare(result, new)
    assert [f["id"] for f in d["fixed"]] == ["EXPO-ENV"] and not d["added"]
    new["modules"] = new["modules"][:3]
    assert compare(result, new)["incomplete"]


def test_email_checks(monkeypatch):
    records = {("example.com", "TXT"): ["v=spf1 +all"], ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=none"]}
    monkeypatch.setattr(email_security, "lookup", lambda n, t: records.get((n, t), []))
    ctx = type("C", (), {"host": urlparse("https://www.example.com/").hostname})()
    assert {f.id for f in email_security.run(ctx)} == {"MAIL-SPF-OPEN", "MAIL-DMARC-NONE", "MAIL-CAA"}
    monkeypatch.setattr(email_security, "lookup", lambda n, t: None)
    assert [f.id for f in email_security.run(ctx)] == ["MAIL-UNKNOWN"]


def test_remote_file_inclusion_witness(https_target):  # noqa: F811
    r = run_scan(https_target, AUTH, profile="pentest", rate=200,
                 options={"offline": True, "rfi_url": "http://witness.example/w.txt"}, log=lambda m: None)
    ids = {f["id"] for f in r["findings"]}
    assert "INC-RFI" in ids and "INC-RCE" not in ids  # data:// réservé au mode agressif
