# -*- coding: utf-8 -*-
"""Priorisation : l'arbre SSVC de la CISA, recopié feuille par feuille (guide CISA, tableau 9)."""
from pathlib import Path

from inova.core.config import validate_scope
from inova.core.models import Finding
from inova.phases.p3_vulnscan import parse_nuclei_jsonl
from inova.phases.p4_priorisation import (CISA_TREE, LEVELS, MISSION_WELL_BEING, automatable,
                                          evaluate, exploitation, technical_impact)

FIXTURES = Path(__file__).parent / "fixtures"


def leaf(e, a, t, m):
    return CISA_TREE[(e, a, t)][LEVELS.index(m)]


def test_arbre_complet_36_feuilles():
    assert len(CISA_TREE) * len(LEVELS) == 36
    assert {d for row in CISA_TREE.values() for d in row} == {"TRACK", "TRACK*", "ATTEND", "ACT"}


def test_feuilles_du_guide_cisa():
    # quelques lignes du tableau 9 du guide de la CISA
    assert leaf("none", "no", "total", "high") == "TRACK*"        # ligne 6
    assert leaf("none", "yes", "partial", "high") == "ATTEND"     # ligne 9
    assert leaf("poc", "no", "total", "medium") == "TRACK*"       # ligne 17
    assert leaf("active", "no", "total", "medium") == "ATTEND"    # ligne 29
    assert leaf("active", "no", "total", "high") == "ACT"         # ligne 30
    assert leaf("active", "yes", "partial", "low") == "ATTEND"    # ligne 31
    assert leaf("active", "yes", "total", "medium") == "ACT"      # ligne 35
    assert leaf("none", "no", "partial", "high") == "TRACK"       # ligne 3


def test_mission_et_bien_etre():
    assert MISSION_WELL_BEING["minimal"]["minimal"] == "low"
    assert MISSION_WELL_BEING["support"]["minimal"] == "medium"
    assert MISSION_WELL_BEING["support"]["irreversible"] == "high"
    assert MISSION_WELL_BEING["essential"]["minimal"] == "high"


def test_kev_prime_sur_epss():
    f = Finding(id="F", title="x", asset="h", severity="high", cve="CVE-2021-41773", epss=0.01)
    assert exploitation(f, {"CVE-2021-41773"})[0] == "active"
    assert exploitation(f, set())[0] == "none"           # KEV consulté, absente, EPSS faible
    f.epss = 0.9
    assert exploitation(f, set())[0] == "poc"            # EPSS = probabilité, pas état actuel
    assert exploitation(f, None)[0] == "active"          # KEV indisponible : EPSS ≥ 0,5 en indice


def test_automatisable_et_impact():
    xss = Finding(id="F", title="Reflected XSS", asset="h", severity="medium", tags=["xss"])
    assert automatable(xss)[0] == "no"
    rce = Finding(id="F", title="ThinkPHP RCE", asset="h", severity="critical", tags=["rce", "thinkphp"])
    assert automatable(rce)[0] == "yes" and technical_impact(rce)[0] == "total"
    login = Finding(id="F", title="Tomcat", asset="h", severity="high", template_id="tomcat-default-login")
    assert technical_impact(login)[0] == "total"
    auth = Finding(id="F", title="x", asset="h", severity="high",
                   cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H")
    assert automatable(auth)[0] == "no" and technical_impact(auth)[0] == "total"
    info = Finding(id="F", title="phpinfo", asset="h", severity="low", tags=["exposure"])
    assert technical_impact(info)[0] == "partial"


def test_decisions_sur_les_constats_de_demo(scope):
    by = {f.template_id: evaluate(f, scope, None)
          for f in parse_nuclei_jsonl(FIXTURES / "sample_nuclei.jsonl")}
    assert by["CVE-2024-4577"]["decision"] == "ACT"          # active, automatisable, totale, actif essentiel
    assert by["default-admin-login"]["decision"] == "ATTEND"  # preuve de concept, totale, essentiel
    for s in by.values():                                     # chaque valeur est justifiée
        assert set(s["why"]) == {"exploitation", "automatable", "technical_impact", "mission_well_being"}


def test_impact_sur_les_personnes_valide(scope):
    assert not validate_scope({**scope, "public_well_being": "material"})
    assert validate_scope({**scope, "public_well_being": "grave"})
