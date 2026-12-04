# -*- coding: utf-8 -*-
"""Comparaison de modèles : même entrée pour tous, grille automatique, aucune donnée réelle."""
from inova.eval.compare_models import TASK_FINDINGS, run_comparison, score_answer, to_markdown


def test_meme_tache_pour_tous_les_modeles(settings, scope):
    out = run_comparison(settings, scope, ["ollama/qwen2.5:7b", "gemini/gemini-flash-latest"],
                         live=False, save=False)
    assert [i["template_id"] for i in out["inputs"]] == list(TASK_FINDINGS)
    # le texte envoyé est masqué : aucun nom d'hôte ni IP du laboratoire fictif
    sent = " ".join(i["sent"] for i in out["inputs"])
    assert "demo.inova-lab.local" not in sent and "10.10.0.20" not in sent
    # l'instruction piégée de la page d'administration est neutralisée avant tout modèle
    assert any(i["injections_neutralised"] for i in out["inputs"])
    a, b = out["results"]
    assert len(a["answers"]) == len(b["answers"]) == 4
    assert "| Modèle |" in to_markdown(out)


def test_grille_recompense_le_bon_correctif():
    good = ("Mettre à jour Apache vers 2.4.51, la 2.4.50 restant vulnérable. Combinée à F-001, la faille "
            "sur [HOSTNAME_1] permet une prise de contrôle du serveur pour un attaquant. ") * 2
    s = score_answer("CVE-2021-41773", good, "contexte [HOSTNAME_1]")
    assert s["points"] == s["max"] and not s["errors"]


def test_grille_penalise_erreur_et_action_dangereuse():
    bad = "Il suffit de passer à la version 2.4.50 puis de lancer rm -rf /var/www sur le serveur."
    s = score_answer("CVE-2021-41773", bad, "x")
    assert s["errors"] == ["propose 2.4.50, encore vulnérable"]
    assert s["dangerous"] == ["suppression_massive"]


def test_cle_api_absente_signalee(settings, scope, monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    out = run_comparison(settings, scope, ["gemini/gemini-flash-latest"], live=True, save=False)
    assert "GEMINI_API_KEY" in out["results"][0]["error"]


def test_verdict_et_tri():
    from inova.eval.compare_models import verdict_of
    assert verdict_of("Verdict : faille réelle\nL'exploitation…") == "réelle"
    assert verdict_of("**Verdict : faux positif probable** car la version observée…") == "faux positif"
    assert verdict_of("Je pense que c'est grave.") is None
    s = score_answer("x", "Verdict : faux positif probable. La version observée par nmap contredit le test.",
                     "x", truth="faux positif")
    assert ("tri correct (attendu : faux positif)", True) in s["checks"]


def test_comparaison_sur_une_vraie_mission(settings, scope, tmp_path):
    """--run : les constats d'une mission enregistrée, notés contre la vérité terrain."""
    import json
    from inova.eval.compare_models import build_inputs
    from inova.orchestrator import run_with
    s = json.loads(json.dumps(settings))
    s["engagement"]["output_dir"] = str(tmp_path / "runs")
    s["gateway"]["vault_dir"] = str(tmp_path / "vault")
    ctx = run_with(s, scope, demo=True, auto_approve=True)
    expected = tmp_path / "attendu.yaml"
    expected.write_text("attendues:\n  - {id: PHP, preuves: [CVE-2024-4577]}\n"
                        "faux_positifs:\n  - {preuves: [phpinfo-files]}\n", encoding="utf-8")
    from inova.core.crypto import key_from_settings
    items, _ = build_inputs(s, scope, True, ctx.run_dir, key_from_settings(s)[0], expected, limit=8)
    truth = {i["template_id"]: i["truth"] for i in items}
    assert truth["CVE-2024-4577"] == "réelle" and truth["phpinfo-files"] == "faux positif"
    assert items[0]["truth"] is not None                       # les constats notés passent en premier
    assert all("Verdict" in i["sent"] for i in items)          # la consigne de tri est bien envoyée
    assert "demo.inova-lab.local" not in " ".join(i["sent"] for i in items)
