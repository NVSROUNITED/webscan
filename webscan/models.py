from __future__ import annotations

from dataclasses import dataclass, field, asdict

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEVERITY_LABELS = {
    "critical": "Critique",
    "high": "Élevée",
    "medium": "Moyenne",
    "low": "Faible",
    "info": "Info",
}
SEVERITY_WEIGHT = {"critical": 40, "high": 20, "medium": 8, "low": 2, "info": 0}


@dataclass
class Finding:
    id: str
    title: str
    severity: str
    category: str
    description: str
    remediation: str = ""
    evidence: str = ""
    url: str = ""
    references: list[str] = field(default_factory=list)
    source: str = "webscan"
    details: list[dict] = field(default_factory=list)  # tableau optionnel (ex. liste de CVE)
    location: str = ""   # où se trouve exactement le problème
    attack: str = ""     # comment un attaquant peut en profiter
    tips: list[str] = field(default_factory=list)  # astuces concrètes de correction

    owasp: str = ""      # catégorie OWASP Top 10:2025
    cwe: str = ""
    effort: str = ""     # effort de correction estimé
    impact: str = ""
    steps: list[str] = field(default_factory=list)  # scénario d'attaque pas à pas
    example: str = ""    # exemple illustratif d'attaque
    fix_code: str = ""   # correctif prêt à adapter
    verify: str = ""     # comment vérifier la correction

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            self.severity = "info"
        if len(self.evidence) > 2000:
            self.evidence = self.evidence[:2000] + "\n[...]"

    def to_dict(self) -> dict:
        return asdict(self)


def score(findings: list[Finding]) -> tuple[int, str]:
    """Score de 0 à 100 et note A à F (heuristique simple)."""
    penalty = sum(SEVERITY_WEIGHT[f.severity] for f in findings)
    value = max(0, 100 - penalty)
    for threshold, grade in ((90, "A"), (75, "B"), (60, "C"), (40, "D"), (20, "E")):
        if value >= threshold:
            return value, grade
    return value, "F"
