from webscan import vulndb
from webscan.checks.server import parse_nvd_item


def test_version_parsing():
    assert vulndb.parse_version("1.0.1f") > vulndb.parse_version("1.0.1")
    assert vulndb.parse_version("1.1.1t") < vulndb.parse_version("1.1.1za")
    assert vulndb.parse_version("2.4.9") < vulndb.parse_version("2.4.10")


def test_branch_logic():
    # même branche corrigée
    assert vulndb.is_affected("1.26.1", "1.11.4", ["1.27.4", "1.26.3"])
    assert not vulndb.is_affected("1.26.3", "1.11.4", ["1.27.4", "1.26.3"])
    # branche ancienne sans correctif mais branches récentes corrigées -> vulnérable
    assert vulndb.is_affected("1.18.0", "0.6.18", ["1.21.0", "1.20.1"])
    # branche plus récente que toutes les corrections -> non vulnérable
    assert not vulndb.is_affected("1.22.0", "0.6.18", ["1.21.0", "1.20.1"])
    # antérieure à l'introduction
    assert not vulndb.is_affected("2.4.48", "2.4.49", ["2.4.51"])


def test_lookup_gives_component_and_fix():
    vulns = {v["cve"]: v for v in vulndb.lookup("apache", "2.4.49")}
    assert "CVE-2021-42013" in vulns and vulns["CVE-2021-42013"]["fixed"] == "2.4.51"
    assert vulns["CVE-2021-42013"]["component"]
    assert not vulndb.lookup("nginx", "1.29.1")
    assert vulndb.is_eol("php", "7.4.33") and not vulndb.is_eol("php", "8.4.1")


def test_parse_nvd_item():
    item = {"cve": {"id": "CVE-2099-0001", "vulnStatus": "Analyzed",
                    "descriptions": [{"lang": "en", "value": "Bug in mod_x."}],
                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]},
                    "configurations": [{"nodes": [{"cpeMatch": [
                        {"vulnerable": True, "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", "versionEndExcluding": "2.4.70"},
                        {"vulnerable": True, "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", "versionEndExcluding": "2.4.20"}]}]}]}}
    r = parse_nvd_item(item, "cpe:2.3:a:apache:http_server", "2.4.41")
    assert r["severity"] == "critical" and r["fixed"] == "2.4.70" and r["score"] == 9.8


def test_challenge_detection():
    from webscan.checks.exposure import is_challenge
    assert is_challenge('<html><script src="/aes.js"></script><script>document.cookie="__test=..."; location.reload();</script></html>')
    assert is_challenge("<title>Just a moment...</title>")
    assert not is_challenge("APP_KEY=secret\nDB_PASSWORD=x")


def test_report_filename_keeps_domain(tmp_path):
    from webscan.report import write_reports
    r = {"started": "2026-12-15T00:00:00+00:00", "host": "www.exemple.fr", "findings": [], "target": "https://www.exemple.fr/",
         "profile": "quick", "duration_s": 1, "requests": 1, "version": "x", "score": 100, "grade": "A",
         "counts": {s: 0 for s in ("critical", "high", "medium", "low", "info")}, "authorization": {"name": "t", "timestamp": "t"},
         "modules": [], "tools": [], "technologies": [], "pages": [], "errors": []}
    files = write_reports(r, tmp_path)
    assert files["html"].endswith("webscan_www.exemple.fr_20261215T000000.html")
