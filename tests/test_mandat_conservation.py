# -*- coding: utf-8 -*-
"""Garde-fous n°6 et n°7 : preuve de la lettre de mission signée, conservation des missions."""
import base64
import datetime as dt
import json
import shutil
from pathlib import Path

import pytest

from inova.guardrails import mandate
from inova.guardrails.scope import OutOfScopeError

ROOT = Path(__file__).resolve().parent.parent
PDF = b"%PDF-1.4\n% lettre de mission factice (test)\n%%EOF\n"
TODAY = dt.date.today().isoformat()


def _scope(urls, **auth):
    return {"authorization": {"client": "Client Test", "reference": "LM-TEST", "signed_by": "RSSI",
                              "valid_from": TODAY, "valid_until": TODAY, **auth},
            "pentest": {"type": "web_boite_noire", "data_classification": "interne", "sector": ""},
            "targets": {"urls": urls}}


def _settings(tmp_path):
    return {"security": {"mandate_dir": str(tmp_path / "mandats")}}


# ---------------------------------------------------------------- lettre de mission
def test_demo_et_laboratoire_exemptes(tmp_path):
    s = _settings(tmp_path)
    assert mandate.verify(s, _scope(["https://client.example.com"]), demo=True)["exempt"] == "démonstration"
    lab = mandate.verify(s, _scope(["http://127.0.0.1:3000", "http://localhost:8080"]), demo=False)
    assert lab["required"] is False and "laboratoire" in lab["exempt"]


def test_cible_reelle_sans_lettre_refusee(tmp_path):
    with pytest.raises(OutOfScopeError, match="lettre de mission signée"):
        mandate.verify(_settings(tmp_path), _scope(["https://client.example.com"]), demo=False)


def test_lettre_verifiee_puis_modifiee(tmp_path):
    s = _settings(tmp_path)
    info = mandate.store(s, "Lettre signée LM 2026.pdf", PDF)
    assert info["file"].endswith(".pdf") and " " not in info["file"]
    sc = _scope(["https://client.example.com"], letter_file=info["file"], letter_sha256=info["sha256"])
    ok = mandate.verify(s, sc, demo=False)
    assert ok["required"] and ok["sha256"] == info["sha256"]
    (tmp_path / "mandats" / info["file"]).write_bytes(PDF + b"ajout")        # lettre altérée
    with pytest.raises(OutOfScopeError, match="modifiée ou remplacée"):
        mandate.verify(s, sc, demo=False)


def test_depot_refuse_un_non_pdf(tmp_path):
    with pytest.raises(ValueError):
        mandate.store(_settings(tmp_path), "lettre.pdf", b"MZ\x90\x00 pas un pdf")


def test_mission_reelle_sans_lettre_ne_demarre_pas(settings, tmp_path):
    from inova.orchestrator import build_context
    s = json.loads(json.dumps(settings))
    s["engagement"]["output_dir"] = str(tmp_path)
    s["security"]["mandate_dir"] = str(tmp_path / "mandats")
    with pytest.raises(OutOfScopeError):
        build_context(s, _scope(["https://client.example.com"]), demo=False, auto_approve=False)
    audit = next(tmp_path.rglob("audit.jsonl")).read_text(encoding="utf-8")
    assert "mandat_refuse" in audit
    ctx = build_context(s, _scope(["http://127.0.0.1:3000"]), demo=False, auto_approve=False)   # labo : accepté
    assert ctx.mandate["required"] is False


def test_nom_de_lettre_controle():
    from inova.core.config import validate_scope
    errs = validate_scope(_scope(["https://client.example.com"], letter_file="../../etc/x.pdf"))
    assert any("nom de lettre" in e for e in errs)
    errs = validate_scope(_scope(["https://client.example.com"], letter_file="a.pdf", letter_sha256="zz"))
    assert any("SHA-256" in e for e in errs)


def test_depot_depuis_l_interface(tmp_path):
    from inova.web.api import InovaAPI
    root = tmp_path / "inova"
    shutil.copytree(ROOT / "config", root / "config",
                    ignore=shutil.ignore_patterns("scope.yaml", "secrets_labo.txt", "mandats"))
    api = InovaAPI(root=root)
    assert api.mandate_status()["required"] is True and not api.mandate_status()["ok"]
    r = api.mandate_upload({"filename": "lettre.pdf", "data": base64.b64encode(PDF).decode()})
    assert (root / "config" / "mandats" / r["file"]).exists()
    assert api.scope["authorization"]["letter_sha256"] == r["sha256"]
    assert api.mandate_status()["ok"] is True
    with pytest.raises(ValueError):
        api.mandate_upload({"filename": "x.pdf", "data": "pas du base64 !"})


# ---------------------------------------------------------------- conservation
def _fake_run(root, name, days_ago, **summ):
    d = root / name
    d.mkdir(parents=True)
    started = (dt.datetime.now() - dt.timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%S")
    (d / "summary.json").write_text(json.dumps({"run": name, "started_at": started, **summ}), encoding="utf-8")
    (d / "mission.json").write_text("{}", encoding="utf-8")
    (d / "rapport.md").write_text("constats réels", encoding="utf-8")


def test_conservation_ne_touche_ni_demo_ni_labo(tmp_path):
    from inova.core.results import purge_missions
    _fake_run(tmp_path, "reelle_ancienne", 40, demo=False, lab=False)
    _fake_run(tmp_path, "reelle_recente", 2, demo=False, lab=False)
    _fake_run(tmp_path, "labo_ancienne", 40, demo=False, lab=True)
    _fake_run(tmp_path, "demo_ancienne", 40, demo=True, lab=False)
    _fake_run(tmp_path, "inconnue_ancienne", 40, demo=False)            # avant le réglage : gardée
    assert purge_missions(tmp_path, 0) == []                             # défaut : rien n'est effacé
    assert purge_missions(tmp_path, 30, keep="reelle_recente") == ["reelle_ancienne"]
    assert not (tmp_path / "reelle_ancienne").exists()
    assert {p.name for p in tmp_path.iterdir()} == {"reelle_recente", "labo_ancienne",
                                                    "demo_ancienne", "inconnue_ancienne"}


def test_conservation_desactivee_par_defaut(settings):
    assert settings["security"]["mission_retention_days"] == 0
