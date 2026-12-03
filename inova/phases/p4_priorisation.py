# -*- coding: utf-8 -*-
"""Phase 4 — Priorisation par risque RÉEL : l'arbre SSVC officiel de la CISA.

Référence : CISA, « Stakeholder-Specific Vulnerability Categorization Guide »
(cisa.gov/ssvc), tableau 9 : 36 feuilles, quatre décisions.

Cinq points de décision :
  1. Exploitation      none | poc | active      état ACTUEL de l'exploitation
  2. Automatable       no | yes                 un attaquant peut-il automatiser les
                                                 étapes 1 à 4 de la kill chain ?
  3. Impact technique  partial | total          contrôle total du composant ou non
  4. Mission prevalence minimal | support | essential   (criticité donnée par le client)
  5. Public well-being minimal | material | irreversible (impact sur les personnes)
  4+5 -> Mission & Well-being : low | medium | high (tableau de la CISA)

Décisions : ACT (immédiat) > ATTEND (rapide) > TRACK* (surveiller) > TRACK (suivi normal).

Ce que SafePent IA ajoute à l'arbre : la façon de RENSEIGNER chaque point à partir des
sorties des outils. Chaque valeur est accompagnée de sa raison, reprise dans le rapport.
"""
from __future__ import annotations

import re
from urllib.parse import urlparse

import requests

from ..core.context import Context
from ..core.models import Finding
from .coherence import assess

ORDER = {"ACT": 0, "ATTEND": 1, "TRACK*": 2, "TRACK": 3}
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"

# ---------------------------------------------------------------------------
# Arbre SSVC de la CISA (guide CISA, tableau 9), recopié feuille par feuille.
# Clé : (exploitation, automatable, impact technique) -> décision pour low / medium / high
# ---------------------------------------------------------------------------
CISA_TREE = {
    ("none", "no", "partial"): ("TRACK", "TRACK", "TRACK"),
    ("none", "no", "total"): ("TRACK", "TRACK", "TRACK*"),
    ("none", "yes", "partial"): ("TRACK", "TRACK", "ATTEND"),
    ("none", "yes", "total"): ("TRACK", "TRACK", "ATTEND"),
    ("poc", "no", "partial"): ("TRACK", "TRACK", "TRACK*"),
    ("poc", "no", "total"): ("TRACK", "TRACK*", "ATTEND"),
    ("poc", "yes", "partial"): ("TRACK", "TRACK", "ATTEND"),
    ("poc", "yes", "total"): ("TRACK", "TRACK*", "ATTEND"),
    ("active", "no", "partial"): ("TRACK", "TRACK", "ATTEND"),
    ("active", "no", "total"): ("TRACK", "ATTEND", "ACT"),
    ("active", "yes", "partial"): ("ATTEND", "ATTEND", "ACT"),
    ("active", "yes", "total"): ("ATTEND", "ACT", "ACT"),
}
LEVELS = ("low", "medium", "high")

# Mission & Well-being (guide CISA) : prevalence x well-being -> low / medium / high
MISSION_WELL_BEING = {
    "minimal": {"minimal": "low", "material": "medium", "irreversible": "high"},
    "support": {"minimal": "medium", "material": "medium", "irreversible": "high"},
    "essential": {"minimal": "high", "material": "high", "irreversible": "high"},
}
# Criticité saisie dans le périmètre -> Mission prevalence
PREVALENCE = {"basse": "minimal", "moyenne": "support", "haute": "essential"}

# Familles de failles reconnues aux étiquettes des tests (nuclei) ou au titre
TOTAL_CONTROL = ("rce", "cmd", "command-injection", "injection", "deserialization",
                 "file-upload", "upload", "default-login", "sqli", "ssti", "xxe", "takeover")
NEEDS_VICTIM = ("xss", "csrf", "redirect", "open-redirect", "clickjacking")
KNOWN_EXPLOIT = TOTAL_CONTROL + ("lfi", "traversal", "exposure", "disclosure", "unauth",
                                 "misconfig", "config", "panel")


# ---------------------------------------------------------------------------
# Sources publiques : seuls des identifiants CVE publics sont envoyés (EPSS),
# le catalogue KEV est téléchargé en entier (rien n'est envoyé).
# ---------------------------------------------------------------------------
def fetch_epss(cves: list[str]) -> dict[str, float]:
    """Score EPSS public (FIRST). N'envoie QUE des identifiants CVE publics."""
    if not cves:
        return {}
    try:
        r = requests.get(EPSS_URL, params={"cve": ",".join(cves)}, timeout=10)
        return {d["cve"]: float(d["epss"]) for d in r.json().get("data", [])}
    except Exception:
        return {}


def fetch_kev() -> set[str] | None:
    """Catalogue CISA des failles exploitées dans la nature. None = indisponible."""
    try:
        r = requests.get(KEV_URL, timeout=15)
        return {v["cveID"] for v in r.json().get("vulnerabilities", [])}
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Les cinq points de décision
# ---------------------------------------------------------------------------
def _has(f: Finding, families) -> str | None:
    """Première famille trouvée, en mot entier, dans les étiquettes, l'identifiant du test ou le titre."""
    text = " ".join([*f.tags, f.template_id or "", f.title]).lower().replace("_", "-")
    return next((k for k in families
                 if re.search(rf"(?<![a-z0-9]){re.escape(k)}(?![a-z0-9])", text)), None)


def _vector(f: Finding) -> dict:
    parts = f.cvss_vector.split("/")
    return dict(p.split(":", 1) for p in parts if ":" in p and not p.startswith("CVSS"))


def exploitation(f: Finding, kev: set[str] | None) -> tuple[str, str]:
    if f.cve and kev is not None and f.cve in kev:
        return "active", "présente dans le catalogue KEV de la CISA (exploitée dans la nature)"
    if kev is None and "kev" in f.tags:
        return "active", "catalogue KEV indisponible : le test du scanner est étiqueté « kev »"
    if kev is None and f.epss >= 0.5:
        return "active", f"catalogue KEV indisponible : EPSS {f.epss:.2f} ≥ 0,5 retenu comme indice"
    if f.epss >= 0.05:
        return "poc", f"EPSS {f.epss:.2f} ≥ 0,05 : méthode d'exploitation connue"
    fam = _has(f, KNOWN_EXPLOIT)
    if fam and f.severity in ("critical", "high"):
        return "poc", f"test public du scanner ({fam}) confirmé, gravité {f.severity}"
    if f.severity == "critical":
        return "poc", "gravité critique"
    return "none", "aucune exploitation ni preuve de concept connue"


def automatable(f: Finding) -> tuple[str, str]:
    """Les outils de SafePent IA testent sans compte : une faille qu'ils détectent est atteinte à
    distance et sans authentification, sauf indication contraire du vecteur CVSS."""
    v = _vector(f)
    if v.get("UI") == "R" or _has(f, NEEDS_VICTIM):
        return "no", "nécessite l'action d'une victime"
    if v.get("PR") in ("L", "H"):
        return "no", "nécessite un compte (vecteur CVSS)"
    if v.get("AV") in ("L", "P"):
        return "no", "accès local ou physique nécessaire"
    return "yes", "détectée à distance par un outil automatique, sans compte ni interaction"


def technical_impact(f: Finding) -> tuple[str, str]:
    v = _vector(f)
    if v and v.get("C") == "H" and v.get("I") == "H":
        return "total", "vecteur CVSS : confidentialité et intégrité totalement compromises"
    fam = _has(f, TOTAL_CONTROL)
    if fam:
        return "total", f"famille « {fam} » : contrôle total du composant"
    return "partial", "fuite d'information ou contrôle limité"


def mission_well_being(f: Finding, scope: dict) -> tuple[str, str]:
    table = {k.lower(): v for k, v in scope.get("asset_criticality", {}).items()}
    host = ((urlparse(f.asset).hostname if "://" in f.asset else f.asset) or "").lower()
    crit = table.get(host, "moyenne")
    prevalence = PREVALENCE.get(crit, "support")
    well_being = scope.get("public_well_being", "minimal")
    if well_being not in MISSION_WELL_BEING["minimal"]:
        well_being = "minimal"
    level = MISSION_WELL_BEING[prevalence][well_being]
    return level, f"criticité {crit} ({prevalence}) × impact sur les personnes {well_being}"


def criticality(f: Finding, scope: dict) -> str:
    table = {k.lower(): v for k, v in scope.get("asset_criticality", {}).items()}
    host = ((urlparse(f.asset).hostname if "://" in f.asset else f.asset) or "").lower()
    return table.get(host, "moyenne")


def evaluate(f: Finding, scope: dict, kev: set[str] | None = None) -> dict:
    e, e_why = exploitation(f, kev)
    a, a_why = automatable(f)
    t, t_why = technical_impact(f)
    m, m_why = mission_well_being(f, scope)
    decision = CISA_TREE[(e, a, t)][LEVELS.index(m)]
    return {"exploitation": e, "automatable": a, "technical_impact": t, "mission_well_being": m,
            "decision": decision,
            "why": {"exploitation": e_why, "automatable": a_why,
                    "technical_impact": t_why, "mission_well_being": m_why}}


def decide(f: Finding, scope: dict, kev: set[str] | None = None) -> str:
    f.ssvc = evaluate(f, scope, kev)
    return f.ssvc["decision"]


def run(ctx: Context) -> None:
    kev = None
    if not ctx.demo:
        missing = [f.cve for f in ctx.findings if f.cve and not f.epss]
        scores = fetch_epss(missing)
        for f in ctx.findings:
            if f.cve in scores:
                f.epss = scores[f.cve]
        if any(f.cve for f in ctx.findings):
            kev = fetch_kev()
            ctx.audit.event("kev", disponible=kev is not None, entrees=len(kev) if kev else 0)
    for f in ctx.findings:
        f.in_kev = bool(kev and f.cve in kev)

    assess(ctx.findings, ctx.services)          # contradictions, confirmation nmap, doublons
    for f in ctx.findings:
        f.decision = decide(f, ctx.scope, kev)
    # à décision égale : gravité, puis CVSS, puis EPSS
    ctx.findings.sort(key=lambda f: (ORDER[f.decision], SEV_ORDER.get(f.severity, 5), -f.cvss, -f.epss))
    for rank, f in enumerate(ctx.findings, start=1):
        f.priority_rank = rank
        tag = f"doublon de {f.duplicate_of}" if f.duplicate_of else f.confidence
        s = f.ssvc
        print(f"   #{rank}  {f.decision:<7} {f.id}  [{s['exploitation']}/{s['automatable']}/"
              f"{s['technical_impact']}/{s['mission_well_being']}]  {f.title}  [{tag}]")
