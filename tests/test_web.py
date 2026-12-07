# -*- coding: utf-8 -*-
"""L'API de l'interface web : cohérence, non-fuite, mission interactive, périmètre, historique."""
import shutil
import time
from pathlib import Path

import pytest

from inova.web.api import InovaAPI

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def api(tmp_path_factory):
    """API sur une copie du projet : les tests n'écrivent ni scope.yaml ni runs/ dans le dépôt."""
    root = tmp_path_factory.mktemp("inova")
    shutil.copytree(ROOT / "config", root / "config", ignore=shutil.ignore_patterns("scope.yaml", "secrets_labo.txt"))
    shutil.copytree(ROOT / "tests" / "fixtures", root / "tests" / "fixtures")
    return InovaAPI(root=root)


def test_aiguillage(api):
    assert api.route({"pentest_type": "web_boite_noire", "data_classification": "public"})["route"] == "LOCAL"
    lourd = {"pentest_type": "multi_applications", "authenticated": True, "custom_application": True,
             "exploitation_chaining": True, "nb_targets": 4}
    assert api.route({**lourd, "data_classification": "interne"})["route"] == "CLOUD"
    assert api.route({**lourd, "data_classification": "secret"})["route"] == "LOCAL_RESTRICTED"


def test_passerelle_cycle_complet(api):
    r = api.mask({"text": "Faille sur https://demo.inova-lab.local/login (10.10.0.20), password=Adm1n2026."})
    assert r["safe"]
    for secret in ("demo.inova-lab.local", "10.10.0.20", "Adm1n2026"):
        assert secret not in r["masked"] and secret not in r["cloud_raw"]
    assert "password=[SECRET_" in r["masked"]             # seule la valeur est masquée
    assert "Adm1n2026" in r["restored"]                   # réinjection locale
    assert "Adm1n2026.." not in r["restored"]             # ponctuation finale préservée


def test_passerelle_refus(api):
    r = api.mask({"text": "Contact : Karim Bennani, +212 6 12 34 56 78"})
    assert not r["safe"] and r["cloud_raw"] is None


def test_mission_secret_ne_sort_rien(api):
    r = api.run({"data_classification": "secret"})
    assert r["decision"]["route"] == "LOCAL_RESTRICTED"
    assert r["outbox"] == [] and all(t["path"] == "LOCAL" for t in r["trace"])


def test_coffre_detruit_apres_mission(api):
    """Remarque des encadrants : la table de correspondance ne survit pas à la mission (réglage par défaut)."""
    r = api.run({"data_classification": "interne"})
    assert r["decision"]["route"] == "CLOUD"
    assert r["vault"]["name"] == r["run"] and r["vault"]["destroyed"]
    assert not list((api.root / ".inova_vault").glob("*.vault"))
    assert "détruite à la fin de la mission" in r["report"]
    # tableau de bord : chaque compteur a son dénominateur
    m = next(m for m in api.history()["missions"] if m["run"] == r["run"])
    assert m["distinct_values"] == r["vault"]["entries"] > 0
    assert m["outbox_checked"] is not None and m["outbox_leak_details"] == []


def test_mission_interactive_autoriser_puis_refuser(api):
    api.mission_start({"data_classification": "interne", "interactive": True})
    answers = [True]                       # 1er re-test autorisé, les suivants refusés
    deadline = time.time() + 60
    while time.time() < deadline:
        s = api.mission_status()
        if s["status"] == "waiting_approval":
            api.mission_decide({"id": s["pending"]["id"], "approve": answers.pop(0) if answers else False})
        elif s["status"] in ("done", "error"):
            break
        time.sleep(0.05)
    assert s["status"] == "done", s.get("error")
    decisions = [d["approved"] for d in s["decisions"]]
    assert decisions[0] is True and len(decisions) >= 2 and not any(decisions[1:])
    checked = [f for f in s["result"]["findings"] if f["decision"] in ("ACT", "ATTEND")]
    # re-test autorisé : reproduit ; re-test refusé : « non testé » (None), pas « non reproduit »
    assert sorted({f["verified"] for f in checked}, key=str) == [None, True]
    assert any("re-test refusé par le pentesteur" in f["alerts"] for f in checked)
    # la page piégée du panneau d'administration a été neutralisée
    assert any(f["alerts"] for f in s["result"]["findings"])
    assert s["result"]["outbox_check"]["ok"]


def test_mauvaise_decision_refusee(api):
    with pytest.raises(ValueError):
        api.mission_decide({"id": "inexistant", "approve": True})


def test_historique(api):
    missions = api.history()["missions"]
    assert len(missions) >= 2 and {"route", "cloud_calls", "outbox_leaks"} <= set(missions[0])
    assert api.history_item(missions[0]["run"])["report"].startswith("# Rapport")
    for bad in ("../config", "..", "x/../../etc"):
        with pytest.raises((ValueError, FileNotFoundError)):
            api.history_item(bad)


def test_perimetre_valide_et_invalide(api):
    scope = api.get_scope()["example"]
    bad = {**scope, "targets": {"domains": ["pas un domaine"], "ip_ranges": ["999.1.1.0/24"], "urls": []}}
    r = api.save_scope({"scope": bad})
    assert not r["ok"] and len(r["errors"]) >= 2
    good = {**scope, "sensitive_terms": scope["sensitive_terms"] + ["ProjetAtlas"]}
    assert api.save_scope({"scope": good})["ok"]
    assert api.scope_file.name == "scope.yaml"
    assert "ProjetAtlas" not in api.mask({"text": "Le ProjetAtlas est exposé"})["masked"]


def test_requete_illisible_ne_fait_pas_planter_le_serveur():
    """Un scanner (nmap -sV, nuclei réseau) envoie des octets non HTTP : réponse 400, sans exception."""
    import socket
    import threading
    from http.server import ThreadingHTTPServer
    from inova.web.server import make_handler
    errors = []
    from types import SimpleNamespace
    fake_api = SimpleNamespace(**{n: (lambda *a, **k: {}) for n in dir(InovaAPI) if not n.startswith("_")})
    srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(fake_api, 0))
    srv.handle_error = lambda request, addr: errors.append(addr)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        for raw in (b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03\r\n\r\n", b"HELP\r\n\r\n", b"GET / HTTP/9.9\r\n\r\n"):
            with socket.create_connection(("127.0.0.1", srv.server_address[1]), timeout=3) as c:
                c.sendall(raw)
                try:
                    c.recv(1024)
                except socket.timeout:
                    # Python 3.12 n'envoie aucune réponse à un début de poignée de main TLS
                    # (même le serveur standard) : ce qui compte, c'est l'absence d'exception.
                    assert raw.startswith(b"\x16\x03")
        # le serveur répond toujours après ces requêtes
        with socket.create_connection(("127.0.0.1", srv.server_address[1]), timeout=3) as c:
            c.sendall(b"GET /api/info HTTP/1.0\r\n\r\n")
            assert c.recv(1024).startswith(b"HTTP/1.0 200")
    finally:
        srv.shutdown()
    assert errors == []


def test_validation_humaine_obligatoire_hors_demo(api, monkeypatch):
    """Outils réels : la case « Validation humaine » décochée est ignorée."""
    from inova.phases import p5_exploitation
    from inova.core.models import Route, RouteDecision
    from types import SimpleNamespace
    seen = []
    ctx = SimpleNamespace(decision=RouteDecision(Route.CLOUD, 1, 0.5, []), auto_approve=False, demo=False,
                          approver=lambda a, d: seen.append(a) or False)
    assert p5_exploitation.validation_mode(ctx) == "humaine"
    assert p5_exploitation._approve(ctx, "re-test", "") == (False, "humain") and seen
    ctx.auto_approve, ctx.demo = True, True
    assert p5_exploitation.validation_mode(ctx) == "automatique (démonstration)"
    ctx.decision = RouteDecision(Route.LOCAL_RESTRICTED, 1, 0.9, [])
    assert p5_exploitation.validation_mode(ctx) == "humaine renforcée"      # jamais automatique
    ok, by = p5_exploitation._approve(ctx, "re-test", "")
    assert by == "humain" and len(seen) == 2


def test_mission_reelle_force_la_validation(api, monkeypatch):
    captured = {}
    import inova.orchestrator as orch
    monkeypatch.setattr(orch, "run_with", lambda *a, **k: captured.update(k) or (_ for _ in ()).throw(RuntimeError("stop")))
    api.mission._run({"source": "tools", "interactive": False})
    assert captured["auto_approve"] is False and captured["approver"] is not None


def test_comparaison_depuis_l_interface(api):
    run = api.run({"source": "demo"})["run"]                 # une mission de démo enregistrée
    with pytest.raises(ValueError):
        api.compare_start({"models": ["openai/gpt-4o"], "run": run})          # hors liste
    with pytest.raises(ValueError):
        api.compare_start({"models": ["ollama/qwen2.5:7b"], "run": "../etc"})  # chemin refusé
    api.compare_start({"models": ["ollama/qwen2.5:7b", "gemini/gemini-flash-latest"], "run": run, "limit": 3})
    for _ in range(300):
        s = api.compare_status()
        if s["status"] != "running":
            break
        time.sleep(0.1)
    assert s["status"] == "done", s["error"]
    out = s["result"]
    assert out["source"]["run"] == run and len(out["inputs"]) == 3
    assert all(r["answers"] for r in out["results"])          # démo : Gemini accepté (données fictives)
    assert "| Modèle |" in out["markdown"]
    listed = api.compare_list()["comparisons"]
    assert listed[0]["name"] == out["name"]
    assert api.compare_item(out["name"])["results"][0]["model"] == "ollama/qwen2.5:7b"


def test_table_de_demo_videe_apres_inactivite(api, monkeypatch):
    from inova.web import api as api_mod
    first = api.passerelle()
    assert first.vault.path is None                          # en mémoire : rien sur le disque
    assert api.passerelle() is first                         # utilisée : conservée
    api._passerelle_used -= api_mod.DEMO_IDLE_S + 1
    assert api.passerelle() is not first and api.demo_vault_resets == 1
