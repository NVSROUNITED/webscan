"""Tests des nouveautés v0.6 : énumération de sous-domaines (+ prise de contrôle), revue des pages sensibles,
et profil approfondi (deep)."""
import pytest

from test_scan import AUTH, https_target  # noqa: F401
from webscan.checks import subdomains
from webscan.context import ScanContext
from webscan.enrich import enrich
from webscan.scanner import PROFILES, run_scan


# ----------------------------------------------------------------------------- Sous-domaines

def _run_subdomains(**options):
    ctx = ScanContext(target="https://example.com/", client=None,
                      options={"subdomain_wordlist": ["www", "dev", "app", "admin"], **options})
    findings = subdomains.run(ctx)
    enrich(findings, ctx.target)  # ajoute attaque / OWASP / fiches comme dans un vrai scan
    return {f.id: f for f in findings}


def test_subdomain_enumeration_and_takeover():
    found = _run_subdomains(
        crtsh_names=["app.example.com", "dev.example.com", "www.example.com"],
        dns_zone={
            "example.com": {"A": ["1.2.3.4"]},
            "www.example.com": {"A": ["1.2.3.4"]},
            "dev.example.com": {"A": ["5.6.7.8"]},
            "app.example.com": {"CNAME": "myapp.github.io"},
        },
        http_probe={
            "example.com": {"status": 200, "server": "nginx", "scheme": "https", "body": "accueil"},
            "www.example.com": {"status": 200, "server": "nginx", "scheme": "https", "body": "accueil"},
            "dev.example.com": {"status": 200, "server": "nginx", "scheme": "https", "body": "dev build"},
            "app.example.com": {"status": 404, "server": "GitHub.com", "scheme": "https",
                                "body": "There isn't a GitHub Pages site here."},
        })
    # Récapitulatif : 4 sous-domaines vivants, avec tableau détaillé.
    assert "SUBDO-FOUND" in found
    assert len(found["SUBDO-FOUND"].details) == 4
    assert found["SUBDO-FOUND"].attack and found["SUBDO-FOUND"].tips

    # CNAME vers une page GitHub non revendiquée -> prise de contrôle possible (élevé).
    assert "SUBDO-TAKEOVER" in found
    tk = found["SUBDO-TAKEOVER"]
    assert tk.severity == "high" and "github" in tk.evidence.lower()
    assert tk.attack and tk.owasp and tk.example and tk.tips

    # dev.* est un environnement hors production exposé (moyen).
    assert "SUBDO-SENSITIVE" in found
    assert found["SUBDO-SENSITIVE"].severity == "medium"
    assert "dev.example.com" in found["SUBDO-SENSITIVE"].evidence


def test_subdomain_no_takeover_when_claimed():
    """Un CNAME tiers qui répond normalement ne doit PAS être signalé comme prise de contrôle."""
    found = _run_subdomains(
        crtsh_names=[],
        dns_zone={"app.example.com": {"CNAME": "myapp.github.io"}, "example.com": {"A": ["1.2.3.4"]}},
        http_probe={"app.example.com": {"status": 200, "server": "GitHub.com", "scheme": "https",
                                        "body": "<html>Mon site</html>"},
                    "example.com": {"status": 200, "server": "nginx", "scheme": "https", "body": "ok"}})
    assert "SUBDO-TAKEOVER" not in found
    assert "SUBDO-FOUND" in found


def test_subdomain_skips_ip_targets():
    ctx = ScanContext(target="https://127.0.0.1/", client=None, options={})
    assert subdomains.run(ctx) == []


# ----------------------------------------------------------------------------- Pages sensibles

@pytest.fixture(scope="module")
def deep_result(https_target):  # noqa: F811
    return run_scan(https_target, AUTH, profile="deep", rate=200,
                    options={"offline": True, "max_requests": 6000,
                             # pas de vraie énumération DNS/réseau pendant les tests :
                             "dns_zone": {}, "crtsh_names": [], "http_probe": {}},
                    log=lambda m: None)


def test_sensitive_pages_review(deep_result):
    ids = {f["id"] for f in deep_result["findings"]}
    assert "PAGE-REVIEW" in ids
    review = next(f for f in deep_result["findings"] if f["id"] == "PAGE-REVIEW")
    assert review["details"]  # tableau page par page
    pages_seen = {row["Page"] for row in review["details"]}
    assert any("/console" in p for p in pages_seen)
    assert any("/contact" in p for p in pages_seen)

    # /console est ouverte sans authentification -> page non protégée (élevé).
    assert "PAGE-UNPROTECTED" in ids
    unprot = next(f for f in deep_result["findings"] if f["id"] == "PAGE-UNPROTECTED")
    assert unprot["severity"] == "high" and "/console" in unprot["evidence"]
    assert unprot["attack"] and unprot["owasp"] and unprot["tips"]

    # /backup/ et /uploads/ listent leur contenu -> fuite d'information (élevé).
    assert "PAGE-LEAK" in ids
    leak = next(f for f in deep_result["findings"] if f["id"] == "PAGE-LEAK")
    assert leak["severity"] == "high"


def test_deep_profile_runs_new_modules(deep_result):
    labels = set(deep_result["modules"])
    assert "Sous-domaines (énumération et prise de contrôle)" in labels
    assert "Pages sensibles (exposition et protection)" in labels
    # le profil approfondi active aussi les dictionnaires étendus
    assert deep_result["profile"] == "deep"


def test_deep_profile_registered():
    assert "deep" in PROFILES and "subdomains" in PROFILES["deep"] and "pages" in PROFILES["deep"]
