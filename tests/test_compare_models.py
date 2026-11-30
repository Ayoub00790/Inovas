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
